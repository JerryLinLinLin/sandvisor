using System.Buffers;
using System.Globalization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Reads the software on a template disk. Injected so orchestration tests run without attaching a disk.
/// </summary>
internal delegate Task<IReadOnlyList<TemplateSoftwareEntry>> TemplateDiskScan(
    string vhdxPath,
    string guestUsername,
    IReadOnlyList<string> excludedGuestPrefixes,
    CancellationToken cancellationToken);

/// <summary>
/// Lists the software on a stopped template by reading its disk, without starting a virtual machine.
/// Everything on the disk is untrusted: the disk is attached read-only, registry hives and shortcuts go through
/// bounded user-mode parsers, no path may pass through a reparse point, and nothing from the disk is executed or
/// handed to the Windows Shell.
/// </summary>
internal static class TemplateSoftwareDiskScanner
{
    private const string SoftwareHivePath = @"Windows\System32\config\SOFTWARE";
    private const string GuestSystemDrive = @"C:\";
    private const string GuestWindowsDirectory = @"C:\Windows\";
    private const int MaxShortcuts = 400;
    private const int MaxVisitedShortcutFolders = 256;
    private const int MaxStartMenuDepth = 4;
    private const int MaxShortcutFileBytes = 256 * 1024;
    private const int MaxDetailChars = 128;
    private const int MaxVersionChars = 64;

    private static readonly TimeSpan s_scanTimeout = TimeSpan.FromSeconds(60);

    private static readonly SearchValues<char> s_invalidGuestPathChars = SearchValues.Create(":*?\"<>|%");

    private static readonly string[] s_machineUninstallKeys =
    [
        InstalledSoftwareFilter.UninstallSubKeyPath,
        @"WOW6432Node\" + InstalledSoftwareFilter.UninstallSubKeyPath,
    ];

    private static readonly string[] s_userUninstallKeys =
    [
        @"Software\" + InstalledSoftwareFilter.UninstallSubKeyPath,
    ];

    private static readonly HashSet<string> s_uninstallValueNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "DisplayName",
        "DisplayVersion",
        "DisplayIcon",
        "Publisher",
        "InstallLocation",
        "EstimatedSize",
        "ParentKeyName",
        "SystemComponent",
    };

    private sealed record InstalledProgram(
        string DisplayName,
        string? Version,
        string? Publisher,
        string? InstallLocation,
        string? IconPath,
        long EstimatedSizeKb);

    /// <summary>
    /// Attaches the template disk read-only and lists its software. Throws when the disk or its registry cannot be
    /// read, so callers never mistake a failed check for a template without new software.
    /// </summary>
    public static async Task<IReadOnlyList<TemplateSoftwareEntry>> ScanAsync(
        string vhdxPath,
        string guestUsername,
        IReadOnlyList<string> excludedGuestPrefixes,
        CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(s_scanTimeout);
        try
        {
            using ReadOnlyVhdxVolumeMount mount = await ReadOnlyVhdxVolumeMount
                .AttachAsync(vhdxPath, timeout.Token)
                .ConfigureAwait(false);
            return ScanVolume(mount.VolumeRootPath, guestUsername, excludedGuestPrefixes, timeout.Token);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(string.Create(
                CultureInfo.InvariantCulture,
                $"Reading the template disk took longer than {s_scanTimeout.TotalSeconds:0} seconds."));
        }
    }

    internal static IReadOnlyList<TemplateSoftwareEntry> ScanVolume(
        string volumeRoot,
        string guestUsername,
        IReadOnlyList<string> excludedGuestPrefixes,
        CancellationToken cancellationToken)
    {
        string profileRoot = $@"C:\Users\{guestUsername}";
        List<InstalledProgram> programs = ReadInstalledPrograms(volumeRoot, profileRoot, excludedGuestPrefixes, cancellationToken);
        List<DiscoveredStartApp> shortcuts = ReadShortcuts(volumeRoot, profileRoot, excludedGuestPrefixes, cancellationToken);

        DateTimeOffset now = DateTimeOffset.UtcNow;
        var entries = new List<TemplateSoftwareEntry>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var programFolders = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < programs.Count; i++)
        {
            InstalledProgram program = programs[i];
            AddProgramFolder(program.InstallLocation, isFile: false, profileRoot, programFolders);
            AddProgramFolder(program.IconPath, isFile: true, profileRoot, programFolders);

            DiscoveredStartApp? shortcut = StartShortcutMatcher.MatchDiscoveredApp(
                program.DisplayName,
                wingetId: null,
                program.InstallLocation,
                program.IconPath,
                shortcuts);
            AddProgramFolder(shortcut?.ResolvedTargetExecutablePath, isFile: true, profileRoot, programFolders);
            if (!names.Add(program.DisplayName) || entries.Count >= TemplateSoftwareMerger.MaxInventoryEntries)
            {
                continue;
            }

            bool isBuiltIn = InstalledSoftwareFilter.IsBuiltInWindowsApp(program.DisplayName, wingetId: null);
            entries.Add(new TemplateSoftwareEntry(
                DisplayName: program.DisplayName,
                Version: WingetVersionComparer.NormalizeDisplayVersion(program.Version) is { Length: > 0 } version
                    ? version
                    : null,
                Publisher: program.Publisher,
                Category: isBuiltIn ? "builtin" : null,
                Source: TemplateSoftwareSource.Manual,
                EstimatedSizeBytes: program.EstimatedSizeKb > 0 ? program.EstimatedSizeKb * 1024L : null,
                InstalledAtUtc: now,
                LaunchTarget: isBuiltIn ? null : shortcut?.LaunchTarget ?? Sanitize(GetExecutableTarget(volumeRoot, program.IconPath)),
                IsLaunchableGuiApp: !isBuiltIn && shortcut is not null));
        }

        var shortcutTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < shortcuts.Count && entries.Count < TemplateSoftwareMerger.MaxInventoryEntries; i++)
        {
            DiscoveredStartApp shortcut = shortcuts[i];
            if (shortcut.ResolvedTargetExecutablePath is not string target
                || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                || target.StartsWith(GuestWindowsDirectory, StringComparison.OrdinalIgnoreCase)
                || IsInsideProgramFolder(target, profileRoot, programFolders)
                || InstalledSoftwareFilter.IsBuiltInWindowsApp(shortcut.DisplayName, wingetId: null)
                || InstalledSoftwareFilter.IsIgnoredInfrastructurePackage(
                    shortcut.DisplayName,
                    wingetId: null,
                    publisher: null,
                    target,
                    expandedInstallLocation: null,
                    excludedGuestPrefixes)
                || !IsGuestFile(volumeRoot, target)
                || !shortcutTargets.Add(target)
                || !names.Add(shortcut.DisplayName))
            {
                continue;
            }

            entries.Add(new TemplateSoftwareEntry(
                DisplayName: shortcut.DisplayName,
                Source: TemplateSoftwareSource.Shortcut,
                InstalledAtUtc: now,
                LaunchTarget: shortcut.LaunchTarget,
                IsLaunchableGuiApp: true));
        }

        return entries;
    }

    private static List<InstalledProgram> ReadInstalledPrograms(
        string volumeRoot,
        string profileRoot,
        IReadOnlyList<string> excludedGuestPrefixes,
        CancellationToken cancellationToken)
    {
        var records = new List<IReadOnlyDictionary<string, string>>();
        if (!OfflineRegistryHiveDiffer.TryReadSubkeyValues(
            volumeRoot,
            SoftwareHivePath,
            s_machineUninstallKeys,
            s_uninstallValueNames,
            records,
            cancellationToken))
        {
            throw new InvalidDataException("The SOFTWARE registry hive on the template disk could not be read.");
        }

        // The profile does not exist before the first sign-in. Once it exists, its hive must be readable.
        // Looking for the file through a linked folder would already make the host open the link's target.
        string userHivePath = $@"{profileRoot[GuestSystemDrive.Length..]}\NTUSER.DAT";
        if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(volumeRoot, userHivePath))
        {
            throw new InvalidDataException("The user profile on the template disk is reached through a link.");
        }

        if (File.Exists(Path.Combine(volumeRoot, userHivePath))
            && !OfflineRegistryHiveDiffer.TryReadSubkeyValues(
                volumeRoot,
                userHivePath,
                s_userUninstallKeys,
                s_uninstallValueNames,
                records,
                cancellationToken))
        {
            throw new InvalidDataException("The user registry hive on the template disk could not be read.");
        }

        var programs = new List<InstalledProgram>();
        for (int i = 0; i < records.Count; i++)
        {
            IReadOnlyDictionary<string, string> record = records[i];
            string? displayName = ResourceNameValidator.CleanGuestName(record.GetValueOrDefault("DisplayName"));
            if (displayName is null
                || GetText(record, "ParentKeyName", MaxDetailChars) is not null
                || (record.TryGetValue("SystemComponent", out string? systemComponent) && systemComponent == "1"))
            {
                continue;
            }

            string? publisher = GetText(record, "Publisher", MaxDetailChars);
            string? installLocation = record.TryGetValue("InstallLocation", out string? rawLocation)
                ? ExpandGuestPath(rawLocation.Trim().Trim('"'), profileRoot)
                : null;
            string? iconPath = record.TryGetValue("DisplayIcon", out string? rawIcon)
                && InstalledSoftwareFilter.TryParseDisplayIcon(ExpandGuestPath(rawIcon.Trim(), profileRoot), out string? parsedIcon, out _)
                ? parsedIcon
                : null;
            if (InstalledSoftwareFilter.IsIgnoredInfrastructurePackage(
                displayName,
                wingetId: null,
                publisher,
                iconPath,
                installLocation,
                excludedGuestPrefixes))
            {
                continue;
            }

            programs.Add(new InstalledProgram(
                displayName,
                GetText(record, "DisplayVersion", MaxVersionChars),
                publisher,
                installLocation,
                iconPath,
                record.TryGetValue("EstimatedSize", out string? rawSize)
                    && uint.TryParse(rawSize, NumberStyles.None, CultureInfo.InvariantCulture, out uint sizeKb)
                    ? sizeKb
                    : 0));
        }

        return programs;
    }

    private static List<DiscoveredStartApp> ReadShortcuts(
        string volumeRoot,
        string profileRoot,
        IReadOnlyList<string> excludedGuestPrefixes,
        CancellationToken cancellationToken)
    {
        var shortcuts = new List<DiscoveredStartApp>();
        (string Folder, int MaxDepth)[] roots =
        [
            (@"C:\ProgramData\Microsoft\Windows\Start Menu\Programs", MaxStartMenuDepth),
            ($@"{profileRoot}\AppData\Roaming\Microsoft\Windows\Start Menu\Programs", MaxStartMenuDepth),
            (@"C:\Users\Public\Desktop", 0),
            ($@"{profileRoot}\Desktop", 0),
        ];

        int visitedFolders = 0;
        for (int i = 0; i < roots.Length; i++)
        {
            var pending = new Stack<(string Folder, int Depth)>();
            pending.Push((roots[i].Folder, 0));
            while (pending.Count > 0 && shortcuts.Count < MaxShortcuts && visitedFolders < MaxVisitedShortcutFolders)
            {
                cancellationToken.ThrowIfCancellationRequested();
                (string guestFolder, int depth) = pending.Pop();
                string relativeFolder = guestFolder[GuestSystemDrive.Length..];
                string hostFolder = Path.Combine(volumeRoot, relativeFolder);
                if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(volumeRoot, relativeFolder)
                    || !Directory.Exists(hostFolder))
                {
                    continue;
                }

                visitedFolders++;
                foreach (string hostPath in Directory.EnumerateFiles(hostFolder, "*.lnk"))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (shortcuts.Count >= MaxShortcuts)
                    {
                        break;
                    }

                    // A crafted entry name can itself contain a path, so only its last part is used.
                    if (TryReadShortcut(volumeRoot, Path.GetFileName(hostPath), guestFolder, profileRoot, excludedGuestPrefixes) is DiscoveredStartApp shortcut)
                    {
                        shortcuts.Add(shortcut);
                    }
                }

                if (depth >= roots[i].MaxDepth)
                {
                    continue;
                }

                foreach (string hostSubfolder in Directory.EnumerateDirectories(hostFolder).Take(MaxVisitedShortcutFolders))
                {
                    string folderName = Path.GetFileName(hostSubfolder);
                    if (!StartShortcutMatcher.IsSkippedStartMenuFolder(folderName))
                    {
                        pending.Push(($@"{guestFolder}\{folderName}", depth + 1));
                    }
                }
            }
        }

        return shortcuts;
    }

    private static DiscoveredStartApp? TryReadShortcut(
        string volumeRoot,
        string fileName,
        string guestFolder,
        string profileRoot,
        IReadOnlyList<string> excludedGuestPrefixes)
    {
        string guestPath = $@"{guestFolder}\{fileName}";
        if (ResourceNameValidator.CleanGuestName(Path.GetFileNameWithoutExtension(fileName)) is not string displayName
            || StartShortcutMatcher.IsIgnoredShortcutName(displayName)
            || Sanitize(new GuestAppLaunchTarget(GuestAppLaunchKind.Shortcut, guestPath)) is not GuestAppLaunchTarget launchTarget
            || ReadShortcutFile(volumeRoot, guestPath) is not byte[] data
            || !ShellLinkParser.TryParse(data, out ParsedShellLink link))
        {
            return null;
        }

        // Installers that use Windows Installer advertisement store no path. Such a shortcut can still be matched to
        // its program by name, but it is never listed as an app of its own.
        string? target = ResolveShortcutTarget(volumeRoot, link, guestFolder, profileRoot);
        if (target is not null
            && (StartShortcutMatcher.IsIgnoredShortcutTarget(target)
                || StartShortcutMatcher.IsExcludedPath(target, excludedGuestPrefixes)))
        {
            return null;
        }

        return new DiscoveredStartApp(
            DisplayName: displayName,
            LaunchTarget: launchTarget,
            ResolvedTargetExecutablePath: target,
            IconSourcePath: null,
            IconIndex: 0,
            IsAppx: false);
    }

    private static byte[]? ReadShortcutFile(string volumeRoot, string guestPath)
    {
        if (!OfflineRegistryHiveDiffer.TryResolveSafeRelativeFile(volumeRoot, guestPath[GuestSystemDrive.Length..], out string hostPath))
        {
            return null;
        }

        try
        {
            using var stream = new FileStream(hostPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length is 0 or > MaxShortcutFileBytes)
            {
                return null;
            }

            byte[] data = new byte[stream.Length];
            stream.ReadExactly(data);
            return data;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    /// <summary>
    /// Returns the guest path a shortcut opens. Shortcuts created on a non-English system can store the path only in
    /// the guest's ANSI code page, and installers that move a shortcut leave a wrong relative path behind, so the
    /// first stored path that exists on the disk wins.
    /// </summary>
    private static string? ResolveShortcutTarget(
        string volumeRoot,
        ParsedShellLink link,
        string guestFolder,
        string profileRoot)
    {
        string? relativePath = link.RelativePath?.Trim();
        string?[] candidates =
        [
            link.EnvironmentTarget,
            link.LocalBasePath,
            string.IsNullOrEmpty(relativePath) ? null : $@"{guestFolder}\{relativePath}",
            string.IsNullOrEmpty(relativePath) || string.IsNullOrWhiteSpace(link.WorkingDirectory)
                ? null
                : $@"{link.WorkingDirectory.Trim()}\{relativePath[(relativePath.LastIndexOf('\\') + 1)..]}",
        ];

        string? firstValid = null;
        for (int i = 0; i < candidates.Length; i++)
        {
            if (candidates[i] is not string candidate
                || NormalizeGuestPath(ExpandGuestPath(candidate, profileRoot)) is not string normalized)
            {
                continue;
            }

            if (IsGuestFile(volumeRoot, normalized))
            {
                return normalized;
            }

            firstValid ??= normalized;
        }

        return firstValid;
    }

    /// <summary>
    /// Returns a plain absolute path on the guest's system drive, or null for anything else.
    /// </summary>
    private static string? NormalizeGuestPath(string? guestPath)
    {
        string trimmed = guestPath?.Trim().Trim('"') ?? string.Empty;
        if (trimmed.Length <= GuestSystemDrive.Length
            || trimmed.Length > GuestAppLaunchTargetValidator.MaxTargetLength
            || !trimmed.StartsWith(GuestSystemDrive, StringComparison.OrdinalIgnoreCase)
            || trimmed.AsSpan(GuestSystemDrive.Length).ContainsAny(s_invalidGuestPathChars)
            || trimmed.Any(char.IsControl))
        {
            return null;
        }

        var segments = new List<string>();
        foreach (string segment in trimmed[GuestSystemDrive.Length..].Split(['\\', '/'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (segment == "..")
            {
                if (segments.Count == 0)
                {
                    return null;
                }

                segments.RemoveAt(segments.Count - 1);
            }
            else if (segment != ".")
            {
                segments.Add(segment);
            }
        }

        return segments.Count == 0 ? null : GuestSystemDrive + string.Join('\\', segments);
    }

    private static bool IsGuestFile(string volumeRoot, string? guestPath) =>
        NormalizeGuestPath(guestPath) is string normalized
        && OfflineRegistryHiveDiffer.TryResolveSafeRelativeFile(
            volumeRoot,
            normalized[GuestSystemDrive.Length..],
            out _);

    private static GuestAppLaunchTarget? GetExecutableTarget(string volumeRoot, string? iconPath)
    {
        return iconPath is not null
            && iconPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            && !StartShortcutMatcher.IsIgnoredExecutablePath(iconPath)
            && IsGuestFile(volumeRoot, iconPath)
            ? new GuestAppLaunchTarget(GuestAppLaunchKind.Executable, NormalizeGuestPath(iconPath)!)
            : null;
    }

    private static GuestAppLaunchTarget? Sanitize(GuestAppLaunchTarget? target) =>
        GuestAppLaunchTargetValidator.TrySanitize(target, out GuestAppLaunchTarget? sanitized, out _) ? sanitized : null;

    private static void AddProgramFolder(string? guestPath, bool isFile, string profileRoot, HashSet<string> folders)
    {
        if (GetProgramFolder(guestPath, isFile, profileRoot) is string folder)
        {
            folders.Add(folder);
        }
    }

    private static bool IsInsideProgramFolder(string guestPath, string profileRoot, HashSet<string> folders)
    {
        if (GetProgramFolder(guestPath, isFile: true, profileRoot) is string programFolder && folders.Contains(programFolder))
        {
            return true;
        }

        foreach (string folder in folders)
        {
            if (guestPath.StartsWith(folder, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Returns the folder that belongs to one program, with a trailing separator: the first folder below a shared
    /// location such as Program Files, or otherwise the folder itself. Shared locations never count as a program folder.
    /// </summary>
    private static string? GetProgramFolder(string? guestPath, bool isFile, string profileRoot)
    {
        if (NormalizeGuestPath(guestPath) is not string normalized
            || normalized.StartsWith(GuestWindowsDirectory, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string folder = isFile
            ? normalized[..(normalized.LastIndexOf('\\') + 1)]
            : normalized + "\\";
        string[] sharedLocations =
        [
            @"C:\Program Files\",
            @"C:\Program Files (x86)\",
            @"C:\ProgramData\",
            $@"{profileRoot}\AppData\Local\Programs\",
            $@"{profileRoot}\AppData\Local\",
            $@"{profileRoot}\AppData\Roaming\",
        ];
        for (int i = 0; i < sharedLocations.Length; i++)
        {
            string shared = sharedLocations[i];
            if (folder.StartsWith(shared, StringComparison.OrdinalIgnoreCase))
            {
                int end = folder.IndexOf('\\', shared.Length);
                return end < 0 ? null : folder[..(end + 1)];
            }
        }

        bool isSharedFolder = folder.Equals(GuestSystemDrive, StringComparison.OrdinalIgnoreCase)
            || folder.Equals(@"C:\Users\", StringComparison.OrdinalIgnoreCase)
            || folder.Equals(@"C:\Users\Public\Desktop\", StringComparison.OrdinalIgnoreCase)
            || folder.Equals($@"{profileRoot}\", StringComparison.OrdinalIgnoreCase)
            || folder.Equals($@"{profileRoot}\Desktop\", StringComparison.OrdinalIgnoreCase)
            || folder.Equals($@"{profileRoot}\Downloads\", StringComparison.OrdinalIgnoreCase)
            || folder.Equals($@"{profileRoot}\Documents\", StringComparison.OrdinalIgnoreCase);
        return isSharedFolder ? null : folder;
    }

    /// <summary>
    /// Expands the variables installers commonly use. Values describe the guest and never come from the host.
    /// </summary>
    private static string ExpandGuestPath(string value, string profileRoot)
    {
        if (!value.Contains('%', StringComparison.Ordinal))
        {
            return value;
        }

        return value
            .Replace("%ProgramFiles(x86)%", @"C:\Program Files (x86)", StringComparison.OrdinalIgnoreCase)
            .Replace("%ProgramFiles%", @"C:\Program Files", StringComparison.OrdinalIgnoreCase)
            .Replace("%ProgramW6432%", @"C:\Program Files", StringComparison.OrdinalIgnoreCase)
            .Replace("%ProgramData%", @"C:\ProgramData", StringComparison.OrdinalIgnoreCase)
            .Replace("%ALLUSERSPROFILE%", @"C:\ProgramData", StringComparison.OrdinalIgnoreCase)
            .Replace("%PUBLIC%", @"C:\Users\Public", StringComparison.OrdinalIgnoreCase)
            .Replace("%LOCALAPPDATA%", $@"{profileRoot}\AppData\Local", StringComparison.OrdinalIgnoreCase)
            .Replace("%APPDATA%", $@"{profileRoot}\AppData\Roaming", StringComparison.OrdinalIgnoreCase)
            .Replace("%USERPROFILE%", profileRoot, StringComparison.OrdinalIgnoreCase)
            .Replace("%SystemRoot%", @"C:\Windows", StringComparison.OrdinalIgnoreCase)
            .Replace("%windir%", @"C:\Windows", StringComparison.OrdinalIgnoreCase)
            .Replace("%SystemDrive%", "C:", StringComparison.OrdinalIgnoreCase);
    }

    private static string? GetText(IReadOnlyDictionary<string, string> record, string valueName, int maxChars)
    {
        if (!record.TryGetValue(valueName, out string? value))
        {
            return null;
        }

        string cleaned = string.Concat(value.Where(static ch => !char.IsControl(ch))).Trim();
        return cleaned.Length == 0 ? null : Truncate(cleaned, maxChars);
    }

    private static string Truncate(string value, int maxChars) =>
        value.Length <= maxChars ? value : value[..maxChars];
}
