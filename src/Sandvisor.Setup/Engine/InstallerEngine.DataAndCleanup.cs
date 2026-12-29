using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Runtime.ExceptionServices;
using System.Security;
using System.Text;
using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Virtualization;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal sealed partial class InstallerEngine
{
    private static readonly EnumerationOptions s_reparseSafeEnumOptions = new()
    {
        RecurseSubdirectories = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        IgnoreInaccessible = true,
    };

    public static bool ReadPersistedContextMenuPreference() =>
        ReadPersistedContextMenuPreference(ResolveEffectiveDataRoots(), ResolveTargetUserSidForState());

    public static bool ReadMachineWideContextMenuPreference() =>
        ReadMachineWideContextMenuPreference(ResolveEffectiveDataRoots());

    internal static bool ReadMachineWideContextMenuPreference(IReadOnlyList<string> dataRoots) =>
        ReadPersistedContextMenuPreference(dataRoots, targetUserSid: null);

    internal static bool ReadPersistedContextMenuPreference(
        IReadOnlyList<string> dataRoots,
        string? targetUserSid)
    {
        for (int i = 0; i < dataRoots.Count; i++)
        {
            if (!TryOpenStateDocument(dataRoots[i], settingNameForLog: null, out JsonDocument? doc))
            {
                continue;
            }

            using (doc!)
            {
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
        }

        return true;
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
            string candidateSid = ProcessTokenHelper.GetCurrentUserSid();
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
            string trimmedLocalAppData = Path.TrimEndingDirectorySeparator(currentLocalAppData.Trim());
            string targetDir = Path.Combine(trimmedLocalAppData, ProductName);
            string? currentProfileRoot = Path.GetDirectoryName(Path.GetDirectoryName(trimmedLocalAppData));
            void CleanupCurrentUser()
            {
                if (!string.IsNullOrWhiteSpace(currentProfileRoot))
                {
                    CleanupProfileAppShortcutsUnderCurrentToken(currentProfileRoot);
                }

                cleanupDirectory(targetDir);
            }

            if (!isCurrentProcessElevated)
            {
                CleanupCurrentUser();
            }
            else if (!runAsCurrentProcessNonElevatedUser(CleanupCurrentUser))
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

        CleanupProfileAppShortcutsUnderCurrentToken(profilePath);

        string appDataDir = Path.Combine(profilePath, "AppData");
        string localDir = Path.Combine(appDataDir, "Local");
        if (DirectoryAclHelper.IsDirectoryReparsePoint(appDataDir)
            || DirectoryAclHelper.IsDirectoryReparsePoint(localDir))
        {
            return;
        }

        cleanupDirectory(Path.Combine(localDir, ProductName));
    }

    private static void CleanupProfileAppShortcutsUnderCurrentToken(string profilePath)
    {
        if (string.IsNullOrWhiteSpace(profilePath)
            || !Directory.Exists(profilePath)
            || DirectoryAclHelper.IsDirectoryReparsePoint(profilePath))
        {
            return;
        }

        string appDataDir = Path.Combine(profilePath, "AppData");
        string localDir = Path.Combine(appDataDir, "Local");
        string roamingDir = Path.Combine(appDataDir, "Roaming");
        string desktopDir = Path.Combine(profilePath, "Desktop");
        if (DirectoryAclHelper.IsDirectoryReparsePoint(appDataDir)
            || DirectoryAclHelper.IsDirectoryReparsePoint(localDir)
            || DirectoryAclHelper.IsDirectoryReparsePoint(roamingDir))
        {
            return;
        }

        string shortcutsRoot = Path.Combine(localDir, ProductName, "AppShortcuts");
        string programsDir = Path.Combine(roamingDir, "Microsoft", "Windows", "Start Menu", "Programs");
        List<string>? extraDesktopDirs = ResolveKnownDesktopDirectoriesForProfileUnderCurrentToken(profilePath);
        AppShortcutManifestStore.RemoveAllTrackedAppShortcuts(
            shortcutsRootOverride: shortcutsRoot,
            programsDirectoryOverride: programsDir,
            desktopDirectoryOverride: desktopDir,
            extraDesktopDirectories: extraDesktopDirs);
    }

    private static List<string>? ResolveKnownDesktopDirectoriesForProfileUnderCurrentToken(string profilePath)
    {
        nint rawThreadToken = nint.Zero;
        SafeKernelHandle? threadToken = null;
        try
        {
            if (Advapi32.OpenThreadToken(
                    Kernel32.GetCurrentThread(),
                    Advapi32.TOKEN_QUERY | Advapi32.TOKEN_IMPERSONATE | Advapi32.TOKEN_DUPLICATE,
                    openAsSelf: 0,
                    out rawThreadToken) != 0
                && rawThreadToken != nint.Zero)
            {
                threadToken = new SafeKernelHandle(rawThreadToken, ownsHandle: true);
            }

            nint queryToken = threadToken?.DangerousGetHandle() ?? nint.Zero;
            string? knownDesktop = Shell32.TryGetKnownFolderPath(in Shell32.FolderIdDesktop, queryToken);
            if (string.IsNullOrWhiteSpace(knownDesktop))
            {
                return null;
            }

            string normalizedProfile = Path.TrimEndingDirectorySeparator(Path.GetFullPath(profilePath));
            string normalizedDesktop = Path.TrimEndingDirectorySeparator(Path.GetFullPath(knownDesktop));
            string? knownProfile = Shell32.TryGetKnownFolderPath(in Shell32.FolderIdProfile, queryToken);
            string? normalizedKnownProfile = string.IsNullOrWhiteSpace(knownProfile)
                ? null
                : Path.TrimEndingDirectorySeparator(Path.GetFullPath(knownProfile));

            // Only include the Known Folder Desktop when it belongs to this exact target user profile
            // (handling OneDrive Known Folder Move and Group Policy Desktop redirection while leaving
            // synthetic test profiles strictly scoped to their own directory).
            bool matchesProfile = !string.IsNullOrWhiteSpace(normalizedKnownProfile)
                && string.Equals(normalizedProfile, normalizedKnownProfile, StringComparison.OrdinalIgnoreCase);
            bool insideProfile = normalizedDesktop.StartsWith(
                normalizedProfile + Path.DirectorySeparatorChar,
                StringComparison.OrdinalIgnoreCase);

            if (!matchesProfile && !insideProfile)
            {
                return null;
            }

            return [normalizedDesktop];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
        finally
        {
            threadToken?.Dispose();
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

        Action<string> scheduleDelete = scheduleRebootDelete ?? ScheduleMoveFileExRebootDelete;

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

        return DeleteOrScheduleReparseSafeTree(path, scheduleDelete);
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
            try
            {
                _ = DeleteOrScheduleReparseSafeTree(path, ScheduleMoveFileExRebootDelete);
            }
            catch (Exception cleanupEx) when (cleanupEx is IOException or UnauthorizedAccessException)
            {
                // Best-effort cleanup.
            }
        }
    }

    private static bool DeleteOrScheduleReparseSafeTree(
        string path,
        Action<string> scheduleRebootDelete)
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(path))
        {
            return false;
        }

        bool usedRebootFallback = false;

        // Best-effort per-file cleanup (strictly skipping reparse points/junctions) + schedule stubborn locked entries for reboot.
        foreach (string file in Directory.EnumerateFiles(path, "*", s_reparseSafeEnumOptions))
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
                if (TryConfirmNonReparseFile(file))
                {
                    scheduleRebootDelete(file);
                    usedRebootFallback = true;
                }
            }
        }

        usedRebootFallback |= DeleteOrScheduleSubdirectoriesForReboot(path, scheduleRebootDelete);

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
            if (!DirectoryAclHelper.IsDirectoryReparsePoint(path))
            {
                scheduleRebootDelete(path);
                usedRebootFallback = true;
            }
        }

        return usedRebootFallback;
    }

    private static bool DeleteOrScheduleSubdirectoriesForReboot(
        string rootPath,
        Action<string> scheduleRebootDelete)
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(rootPath))
        {
            return false;
        }

        var subdirectories = new List<string>(Directory.EnumerateDirectories(rootPath, "*", s_reparseSafeEnumOptions));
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

    private static void ScheduleMoveFileExRebootDelete(string target) =>
        _ = Kernel32.MoveFileExW(target, null, Kernel32.MOVEFILE_DELAY_UNTIL_REBOOT);

    private static bool TryConfirmNonReparseFile(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void ClearReadOnlyAttributes(string directory)
    {
        foreach (string file in Directory.EnumerateFiles(directory, "*", s_reparseSafeEnumOptions))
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
        TryGetInteractiveDesktopUserSid() ?? ProcessTokenHelper.GetCurrentUserSid();

    private static string? TryReadDataRootPathFromStateFile(string dataRoot) =>
        TryReadSettingsStringFromStateFile(dataRoot, "dataRootPath", targetUserSid: null);

    internal static string? TryReadUiLanguageFromStateFile(string dataRoot, string? targetUserSid = null) =>
        TryReadSettingsStringFromStateFile(dataRoot, "uiLanguage", targetUserSid ?? ResolveTargetUserSidForState());

    private static string? TryReadSettingsStringFromStateFile(
        string dataRoot,
        string propertyName,
        string? targetUserSid)
    {
        if (!TryOpenStateDocument(dataRoot, propertyName, out JsonDocument? document))
        {
            return null;
        }

        using (document!)
        {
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
    }

    private static bool TryOpenStateDocument(
        string dataRoot,
        string? settingNameForLog,
        [NotNullWhen(true)] out JsonDocument? document)
    {
        document = null;
        if (string.IsNullOrWhiteSpace(dataRoot)
            || !Directory.Exists(dataRoot)
            || DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot))
        {
            return false;
        }

        string stateFilePath = Path.Combine(dataRoot, SandvisorConfigStore.StateFileName);
        if (!File.Exists(stateFilePath))
        {
            return false;
        }

        try
        {
            if ((File.GetAttributes(stateFilePath) & FileAttributes.ReparsePoint) != 0)
            {
                if (!string.IsNullOrWhiteSpace(settingNameForLog))
                {
                    SetupDiagnosticLog.Warning(
                        $"Skipping state file '{stateFilePath}' while reading setting '{settingNameForLog}' because it is a reparse point.");
                }

                return false;
            }

            using var stream = new FileStream(
                stateFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            JsonDocument parsed = JsonDocument.Parse(stream);
            if (parsed.RootElement.ValueKind != JsonValueKind.Object)
            {
                parsed.Dispose();
                return false;
            }

            document = parsed;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            if (!string.IsNullOrWhiteSpace(settingNameForLog))
            {
                SetupDiagnosticLog.Warning(
                    $"Unable to inspect '{stateFilePath}' while reading setting '{settingNameForLog}'.",
                    ex);
            }

            return false;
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
            fullPath = SafeHostFileAccess.ValidateCallerHostPathSyntax(rawPath.Trim().Trim('"'));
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
}
