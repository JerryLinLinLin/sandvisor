using System.Text.Json;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Core.Shell;

/// <summary>
/// Manages per-user shortcut paths, host-shortcut collision avoidance, manifest persistence,
/// and deterministic validated cleanup for Sandvisor Apps Launcher Desktop and Start Menu shortcuts.
/// All writes stay strictly under the current user's profile (zero UAC required).
/// </summary>
public static class AppShortcutManifestStore
{
    public const int CurrentManifestVersion = 1;
    public const string StartMenuAppsFolderName = "Sandvisor Apps";
    public const string ManifestFileName = "manifest.json";
    public const string IconsSubdirectoryName = "Icons";
    public const string LaunchAppFlag = "--launch-app";
    public const string DefaultAppExecutableFileName = "Sandvisor.App.exe";

    private static readonly HashSet<string> s_reservedWindowsDeviceNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    public static string GetShortcutsRootDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        return Path.Combine(localAppData, "Sandvisor", "AppShortcuts");
    }

    public static string GetIconsDirectory(string? shortcutsRootOverride = null)
    {
        string root = string.IsNullOrWhiteSpace(shortcutsRootOverride)
            ? GetShortcutsRootDirectory()
            : Path.GetFullPath(shortcutsRootOverride);
        return Path.Combine(root, IconsSubdirectoryName);
    }

    public static string GetManifestPath(string? shortcutsRootOverride = null)
    {
        string root = string.IsNullOrWhiteSpace(shortcutsRootOverride)
            ? GetShortcutsRootDirectory()
            : Path.GetFullPath(shortcutsRootOverride);
        return Path.Combine(root, ManifestFileName);
    }

    public static string GetStartMenuAppsDirectory(string? programsDirectoryOverride = null)
    {
        string programs = string.IsNullOrWhiteSpace(programsDirectoryOverride)
            ? Environment.GetFolderPath(Environment.SpecialFolder.Programs)
            : Path.GetFullPath(programsDirectoryOverride);
        return Path.Combine(programs, StartMenuAppsFolderName);
    }

    public static string GetUserDesktopDirectory(string? desktopDirectoryOverride = null)
    {
        return string.IsNullOrWhiteSpace(desktopDirectoryOverride)
            ? Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)
            : Path.GetFullPath(desktopDirectoryOverride);
    }

    public static string SanitizeShortcutFileName(string displayName)
    {
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return "Sandvisor App";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        char[] chars = displayName.Trim().ToCharArray();
        for (int i = 0; i < chars.Length; i++)
        {
            if (Array.IndexOf(invalid, chars[i]) >= 0 || chars[i] < 0x20)
            {
                chars[i] = '_';
            }
        }

        string cleaned = new string(chars).Trim().TrimEnd('.', ' ');
        if (cleaned.Length > 80)
        {
            cleaned = cleaned[..80].TrimEnd('.', ' ');
        }

        if (string.IsNullOrWhiteSpace(cleaned))
        {
            return "Sandvisor App";
        }

        // Guard Windows reserved DOS device names (Win32 checks the stem before the first '.', trimmed of trailing spaces).
        int dotIdx = cleaned.IndexOf('.');
        string stem = (dotIdx >= 0 ? cleaned[..dotIdx] : cleaned).TrimEnd(' ');
        if (s_reservedWindowsDeviceNames.Contains(stem))
        {
            cleaned = $"_{cleaned}";
        }

        return cleaned;
    }

    /// <summary>
    /// Picks a collision-safe shortcut path. If <c>&lt;Name&gt;.lnk</c> already exists and belongs
    /// to a non-Sandvisor host application, appends <c> (Sandvisor)</c> so host shortcuts are never overwritten.
    /// </summary>
    public static string ResolveCollisionSafeShortcutPath(
        string directory,
        string displayName,
        string appId,
        string sandvisorAppExecutablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        ResourceIdValidator.ValidateOrThrow(appId, nameof(appId));

        string normalizedAppId = appId.Trim();
        string safeName = SanitizeShortcutFileName(displayName);
        string primaryPath = Path.Combine(directory, $"{safeName}.lnk");
        if (!File.Exists(primaryPath)
            || IsOwnedBySandvisorAppShortcut(primaryPath, normalizedAppId, sandvisorAppExecutablePath))
        {
            return primaryPath;
        }

        string suffixedBase = $"{safeName} (Sandvisor)";
        string suffixedPath = Path.Combine(directory, $"{suffixedBase}.lnk");
        if (!File.Exists(suffixedPath)
            || IsOwnedBySandvisorAppShortcut(suffixedPath, normalizedAppId, sandvisorAppExecutablePath))
        {
            return suffixedPath;
        }

        for (int index = 2; index <= 99; index++)
        {
            string numbered = Path.Combine(directory, $"{suffixedBase} {index}.lnk");
            if (!File.Exists(numbered)
                || IsOwnedBySandvisorAppShortcut(numbered, normalizedAppId, sandvisorAppExecutablePath))
            {
                return numbered;
            }
        }

        string safeToken = SanitizeShortcutFileName(normalizedAppId);
        string shortToken = safeToken.Length > 8 ? safeToken[..8] : safeToken;
        return Path.Combine(directory, $"{safeName} ({shortToken}).lnk");
    }

    public static bool IsOwnedBySandvisorAppShortcut(
        string shortcutPath,
        string appId,
        string sandvisorAppExecutablePath)
    {
        if (!ResourceIdValidator.IsValidId(appId))
        {
            return false;
        }

        if (!ShellShortcutWriter.TryReadShortcut(shortcutPath, out ShellShortcutInfo? info) || info is null)
        {
            return false;
        }

        string expectedFileName = Path.GetFileName(sandvisorAppExecutablePath);
        string actualFileName = Path.GetFileName(info.TargetPath);
        if (!string.Equals(actualFileName, expectedFileName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string expectedArgs = $"{LaunchAppFlag} {appId.Trim()}";
        return !string.IsNullOrWhiteSpace(info.Arguments)
            && string.Equals(info.Arguments.Trim(), expectedArgs, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsAnySandvisorAppShortcut(
        string shortcutPath,
        string expectedExecutableFileName = DefaultAppExecutableFileName)
    {
        if (!ShellShortcutWriter.TryReadShortcut(shortcutPath, out ShellShortcutInfo? info) || info is null)
        {
            return false;
        }

        string actualFileName = Path.GetFileName(info.TargetPath);
        if (!string.Equals(actualFileName, expectedExecutableFileName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (string.IsNullOrWhiteSpace(info.Arguments))
        {
            return false;
        }

        string trimmedArgs = info.Arguments.Trim();
        if (!trimmedArgs.StartsWith(LaunchAppFlag + " ", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string candidateId = trimmedArgs[(LaunchAppFlag.Length + 1)..].Trim();
        return ResourceIdValidator.IsValidId(candidateId);
    }

    public static AppShortcutManifestDocument LoadManifest(string? shortcutsRootOverride = null)
    {
        string path = GetManifestPath(shortcutsRootOverride);
        if (!File.Exists(path) || IsPathOrParentReparsePoint(path))
        {
            return new AppShortcutManifestDocument(CurrentManifestVersion, []);
        }

        try
        {
            byte[] bytes = File.ReadAllBytes(path);
            AppShortcutManifestDocument? doc = JsonSerializer.Deserialize(
                bytes,
                AppShortcutManifestJsonContext.Default.AppShortcutManifestDocument);
            if (doc is null || doc.Entries is null)
            {
                return new AppShortcutManifestDocument(CurrentManifestVersion, []);
            }

            List<AppShortcutManifestEntry> cleaned = new(doc.Entries.Count);
            for (int i = 0; i < doc.Entries.Count; i++)
            {
                AppShortcutManifestEntry? entry = doc.Entries[i];
                if (entry is not null && ResourceIdValidator.IsValidId(entry.AppId))
                {
                    cleaned.Add(entry);
                }
            }

            return new AppShortcutManifestDocument(CurrentManifestVersion, cleaned);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new AppShortcutManifestDocument(CurrentManifestVersion, []);
        }
    }

    public static void SaveManifest(
        AppShortcutManifestDocument document,
        string? shortcutsRootOverride = null)
    {
        ArgumentNullException.ThrowIfNull(document);

        string path = GetManifestPath(shortcutsRootOverride);
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
            if (DirectoryAclHelper.IsDirectoryReparsePoint(dir))
            {
                throw new IOException($"Refusing to write shortcut manifest into reparse point '{dir}'.");
            }
        }

        string tempPath = path + $".{Guid.NewGuid():N}.tmp";
        try
        {
            byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(
                document,
                AppShortcutManifestJsonContext.Default.AppShortcutManifestDocument);
            File.WriteAllBytes(tempPath, bytes);
            File.Move(tempPath, path, overwrite: true);
        }
        finally
        {
            TryDeleteFileBestEffort(tempPath);
        }
    }

    /// <summary>
    /// Removes tracked Sandvisor app shortcuts strictly within validated per-user directories
    /// (Desktop <c>.lnk</c> owned by Sandvisor, Start Menu <c>Sandvisor Apps\*.lnk</c>, and
    /// <c>AppShortcuts\Icons\*.ico</c>), refusing symlinks, junctions, and out-of-scope paths.
    /// Must only be executed under the target user's non-elevated security context.
    /// </summary>
    public static void RemoveAllTrackedAppShortcuts(
        string? shortcutsRootOverride = null,
        string? programsDirectoryOverride = null,
        string? desktopDirectoryOverride = null,
        IReadOnlyList<string>? extraDesktopDirectories = null)
    {
        var desktopDirs = new List<string>();
        var seenDesktopDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddDesktopCandidate(string? dir)
        {
            if (string.IsNullOrWhiteSpace(dir))
            {
                return;
            }

            try
            {
                string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(dir));
                if (seenDesktopDirs.Add(full))
                {
                    desktopDirs.Add(full);
                }
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // Ignore malformed candidate directory.
            }
        }

        AddDesktopCandidate(GetUserDesktopDirectory(desktopDirectoryOverride));
        if (extraDesktopDirectories is not null)
        {
            for (int i = 0; i < extraDesktopDirectories.Count; i++)
            {
                AddDesktopCandidate(extraDesktopDirectories[i]);
            }
        }

        string startMenuAppsDir = GetStartMenuAppsDirectory(programsDirectoryOverride);
        string iconsDir = GetIconsDirectory(shortcutsRootOverride);
        string rootDir = string.IsNullOrWhiteSpace(shortcutsRootOverride)
            ? GetShortcutsRootDirectory()
            : Path.GetFullPath(shortcutsRootOverride);

        AppShortcutManifestDocument manifest = LoadManifest(shortcutsRootOverride);
        for (int i = 0; i < manifest.Entries.Count; i++)
        {
            AppShortcutManifestEntry entry = manifest.Entries[i];
            for (int d = 0; d < desktopDirs.Count; d++)
            {
                if (TryDeleteValidatedDirectChildFile(
                        entry.DesktopShortcutPath,
                        desktopDirs[d],
                        expectedExtension: ".lnk",
                        requireSandvisorShortcutOwnership: true))
                {
                    break;
                }
            }

            TryDeleteValidatedDirectChildFile(
                entry.StartMenuShortcutPath,
                startMenuAppsDir,
                expectedExtension: ".lnk",
                requireSandvisorShortcutOwnership: false);

            TryDeleteValidatedDirectChildFile(
                entry.IconFilePath,
                iconsDir,
                expectedExtension: ".ico",
                requireSandvisorShortcutOwnership: false);
        }

        DeleteDirectoryTreeRefusingReparsePoints(startMenuAppsDir);
        DeleteDirectoryTreeRefusingReparsePoints(rootDir);
    }

    /// <summary>
    /// Deletes a file ONLY when it is a direct, non-reparse-point child of
    /// <paramref name="expectedParentDirectory"/> with <paramref name="expectedExtension"/>
    /// (and optionally verified as a Sandvisor app shortcut).
    /// </summary>
    public static bool TryDeleteValidatedDirectChildFile(
        string? candidatePath,
        string expectedParentDirectory,
        string expectedExtension,
        bool requireSandvisorShortcutOwnership,
        string expectedExecutableFileName = DefaultAppExecutableFileName)
    {
        if (string.IsNullOrWhiteSpace(candidatePath) || string.IsNullOrWhiteSpace(expectedParentDirectory))
        {
            return false;
        }

        try
        {
            string fullParent = Path.GetFullPath(expectedParentDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string fullCandidate = Path.GetFullPath(candidatePath);
            string? candidateParent = Path.GetDirectoryName(fullCandidate)?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);

            if (!string.Equals(candidateParent, fullParent, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!fullCandidate.EndsWith(expectedExtension, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            if (!Directory.Exists(fullParent) || DirectoryAclHelper.IsDirectoryReparsePoint(fullParent))
            {
                return false;
            }

            if (!File.Exists(fullCandidate))
            {
                return false;
            }

            FileAttributes attrs = File.GetAttributes(fullCandidate);
            if ((attrs & FileAttributes.ReparsePoint) != 0 || (attrs & FileAttributes.Directory) != 0)
            {
                return false;
            }

            if (requireSandvisorShortcutOwnership
                && !IsAnySandvisorAppShortcut(fullCandidate, expectedExecutableFileName))
            {
                return false;
            }

            File.Delete(fullCandidate);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return false;
        }
    }

    public static void DeleteDirectoryTreeRefusingReparsePoints(string? rootDir)
    {
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
        {
            return;
        }

        try
        {
            if (DirectoryAclHelper.IsDirectoryReparsePoint(rootDir))
            {
                return;
            }

            foreach (string entry in Directory.EnumerateFileSystemEntries(rootDir))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(entry);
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
                        File.Delete(entry);
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            if (!DirectoryAclHelper.IsDirectoryReparsePoint(rootDir))
            {
                Directory.Delete(rootDir, recursive: false);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    public static void TryDeleteFileBestEffort(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        try
        {
            if (File.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) == 0)
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static bool IsPathOrParentReparsePoint(string filePath)
    {
        try
        {
            if (File.Exists(filePath) && (File.GetAttributes(filePath) & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            string? parent = Path.GetDirectoryName(filePath);
            return !string.IsNullOrWhiteSpace(parent) && DirectoryAclHelper.IsDirectoryReparsePoint(parent);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }
}
