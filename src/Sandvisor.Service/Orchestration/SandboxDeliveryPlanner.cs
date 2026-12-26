using System.Buffers;
using System.Globalization;
using System.Text;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

internal sealed record PlannedShareMount(
    string? RuleId,
    HcsPlan9Share Share,
    string GuestMountPoint,
    bool ReadOnly,
    bool AddAtRuntime,
    bool IsExtraShare,
    string? ConfiguredHostPath = null);

internal sealed record PlannedSingleCopyFile(
    string HostFilePath,
    string GuestDestinationPath,
    bool HasExplicitGuestPath = false);

internal sealed record PlannedDirectoryCopy(
    string HostDirectoryPath,
    string GuestDestinationRoot,
    bool HasExplicitGuestPath = false);

internal sealed record PlannedVirtualFileMount(
    string ShareId,
    string ShareAccessName,
    string VirtualFileName,
    string HostFilePath,
    string GuestMountPoint,
    bool IsProfileRule,
    string? ConfiguredHostPath = null);

internal sealed record ResolvedTargetItem(
    string HostPath,
    bool IsDirectory,
    FileDeliveryMode EffectiveMode);

/// <summary>
/// Pure stateless launch-target normalization, Plan 9 / single-copy / virtual-file delivery planning,
/// guest drop-folder resolution and rebasing, watch-path construction, and display-name synthesis.
/// </summary>
internal static class SandboxDeliveryPlanner
{
    internal const int MaxLaunchTargets = 64;
    internal const string ExplorerExecutablePath = @"C:\Windows\explorer.exe";
    internal const string DefaultExplorerWorkingDirectory = @"C:\Users";
    internal const string AggregatedMappedFilesShareAccessName = "vmap-files";
    internal const string AggregatedMappedFilesFolderName = "Mapped Files";

    private static readonly SearchValues<char> s_invalidGuestUsernameChars =
        SearchValues.Create(Path.GetInvalidFileNameChars());

    public static string ResolveGuestMountPoint(SharedFolderRule rule, HcsPlan9Share share)
    {
        return string.IsNullOrWhiteSpace(rule.GuestMountPath)
            ? $@"{SandvisorConstants.DefaultGuestSharesRoot}\{share.AccessName}"
            : rule.GuestMountPath.Trim();
    }

    internal static string ResolveVirtualFileProfileMountPoint(SharedFolderRule rule, string fallbackAccessName)
    {
        if (!string.IsNullOrWhiteSpace(rule.GuestMountPath))
        {
            return rule.GuestMountPath.Trim();
        }

        return $@"{SandvisorConstants.DefaultGuestSharesRoot}\{fallbackAccessName}";
    }

    internal static (string? Path, bool? IsDirectory) ResolvePrimaryLaunchTarget(
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets,
        IReadOnlyList<string> targetPaths,
        string? existingPath,
        bool? existingIsDirectory)
    {
        if (!string.IsNullOrWhiteSpace(existingPath))
        {
            return (existingPath.Trim(), existingIsDirectory);
        }

        if (resolvedTargets is { Count: > 0 } && !string.IsNullOrWhiteSpace(resolvedTargets[0].HostPath))
        {
            return (resolvedTargets[0].HostPath.Trim(), resolvedTargets[0].IsDirectory);
        }

        if (targetPaths.Count > 0 && !string.IsNullOrWhiteSpace(targetPaths[0]))
        {
            string candidate = targetPaths[0].Trim();
            return (candidate, Directory.Exists(candidate));
        }

        return (null, null);
    }

    internal static GuestLaunchDescriptor PlanDeliveryAndLaunch(
        SandboxProfile profile,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        bool fromStandby,
        bool restoringSavedState,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        CallerIdentityInfo? caller = null)
    {
        return PlanDeliveryAndLaunch(
            profile,
            targetPaths,
            arguments,
            guestDropFolder,
            fromStandby,
            restoringSavedState,
            plannedMounts,
            plannedCopies,
            plannedDirectoryCopies: null,
            plannedVirtualMounts: null,
            resolvedTargets: null,
            caller: caller);
    }

    internal static GuestLaunchDescriptor PlanDeliveryAndLaunch(
        SandboxProfile profile,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        bool fromStandby,
        bool restoringSavedState,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        List<PlannedDirectoryCopy>? plannedDirectoryCopies,
        List<PlannedVirtualFileMount>? plannedVirtualMounts,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets = null,
        CallerIdentityInfo? caller = null)
    {
        _ = fromStandby;
        string effectiveDropFolder = string.IsNullOrWhiteSpace(guestDropFolder)
            ? ResolveGuestDropFolder(defaultDropLocation: null)
            : guestDropFolder.Trim();

        bool DirectoryExistsForCaller(string path) =>
            caller is not null
                ? ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(path))
                : Directory.Exists(path);

        bool FileExistsForCaller(string path) =>
            caller is not null
                ? ProcessTokenHelper.RunAsCaller(caller, () => File.Exists(path))
                : File.Exists(path);

        if (profile.SharedFolders is { Count: > 0 })
        {
            for (int i = 0; i < profile.SharedFolders.Count; i++)
            {
                SharedFolderRule rule = profile.SharedFolders[i];
                if (string.IsNullOrWhiteSpace(rule.HostPath))
                {
                    continue;
                }

                if (rule.UseSingleCopy)
                {
                    if (plannedDirectoryCopies is not null && DirectoryExistsForCaller(rule.HostPath))
                    {
                        bool hasExplicitGuestPath = !string.IsNullOrWhiteSpace(rule.GuestMountPath);
                        string destRoot = hasExplicitGuestPath
                            ? rule.GuestMountPath!.Trim()
                            : Path.Combine(effectiveDropFolder, Path.GetFileName(Path.TrimEndingDirectorySeparator(rule.HostPath)));
                        plannedDirectoryCopies.Add(new PlannedDirectoryCopy(rule.HostPath, destRoot, hasExplicitGuestPath));
                    }
                    else
                    {
                        CollectSingleCopyFiles(rule, effectiveDropFolder, plannedCopies, caller);
                    }
                }
                else if (rule.IsFile)
                {
                    if (plannedVirtualMounts is not null && FileExistsForCaller(rule.HostPath))
                    {
                        string shareId = string.IsNullOrWhiteSpace(rule.Id) ? $"vprof-{Guid.NewGuid().ToString("N")[..8]}" : rule.Id;
                        string accessName = $"vprof-{Guid.NewGuid().ToString("N")[..8]}";
                        string fileName = Path.GetFileName(rule.HostPath);
                        string mountPoint = ResolveVirtualFileProfileMountPoint(rule, accessName);
                        plannedVirtualMounts.Add(new PlannedVirtualFileMount(
                            ShareId: shareId,
                            ShareAccessName: accessName,
                            VirtualFileName: fileName,
                            HostFilePath: rule.HostPath,
                            GuestMountPoint: mountPoint,
                            IsProfileRule: true,
                            ConfiguredHostPath: rule.HostPath));
                    }
                }
                else if (DirectoryExistsForCaller(rule.HostPath))
                {
                    HcsPlan9Share share = HcsComputeManager.CreatePlan9Share(rule, SandvisorConstants.Plan9Port);
                    string mountPoint = ResolveGuestMountPoint(rule, share);

                    plannedMounts.Add(new PlannedShareMount(
                        RuleId: rule.Id,
                        Share: share,
                        GuestMountPoint: mountPoint,
                        ReadOnly: rule.ReadOnly,
                        AddAtRuntime: true,
                        IsExtraShare: false,
                        ConfiguredHostPath: rule.HostPath));
                }
            }
        }

        IReadOnlyList<ResolvedTargetItem> effectiveTargets;
        if (resolvedTargets is not null)
        {
            effectiveTargets = resolvedTargets;
        }
        else if (targetPaths.Count == 0)
        {
            effectiveTargets = [];
        }
        else
        {
            var synthesized = new List<ResolvedTargetItem>(targetPaths.Count);
            for (int i = 0; i < targetPaths.Count; i++)
            {
                bool isDir = DirectoryExistsForCaller(targetPaths[i]);
                synthesized.Add(new ResolvedTargetItem(
                    targetPaths[i],
                    isDir,
                    HostPathMappingPolicy.ResolveEffectiveMode(FileDeliveryMode.Auto, isFile: !isDir)));
            }

            effectiveTargets = synthesized;
        }

        if (effectiveTargets.Count == 0)
        {
            // Always populate a visible interactive window launch command (Explorer) when TargetPath is null.
            return CreateDefaultExplorerLaunchDescriptor();
        }

        HashSet<string> usedEntryNames = CreateSeededDropEntryNames(
            plannedMounts,
            plannedCopies,
            effectiveDropFolder,
            plannedDirectoryCopies,
            plannedVirtualMounts);

        if (effectiveTargets.Count == 1)
        {
            ResolvedTargetItem item = effectiveTargets[0];

            if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFileName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedEntryNames);
                string guestDestination = Path.Combine(effectiveDropFolder, uniqueFileName);
                plannedCopies.Add(new PlannedSingleCopyFile(item.HostPath, guestDestination));
                return BuildGuestLaunchDescriptor(
                    item.HostPath,
                    isDirectory: false,
                    effectiveDropFolder,
                    arguments,
                    guestFileNameOverride: uniqueFileName);
            }

            if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
            {
                string shortId = Guid.NewGuid().ToString("N")[..8];
                string shareId = $"vmap-{shortId}";
                string shareAccessName = $"vfile-{shortId}";
                string fileName = Path.GetFileName(item.HostPath);
                string guestMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\Mapped\{shortId}";

                plannedVirtualMounts?.Add(new PlannedVirtualFileMount(
                    ShareId: shareId,
                    ShareAccessName: shareAccessName,
                    VirtualFileName: fileName,
                    HostFilePath: item.HostPath,
                    GuestMountPoint: guestMountPoint,
                    IsProfileRule: false,
                    ConfiguredHostPath: item.HostPath));

                return BuildGuestLaunchDescriptor(
                    item.HostPath,
                    isDirectory: false,
                    guestMountPoint,
                    arguments,
                    guestFileNameOverride: fileName);
            }

            if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestDestRoot = Path.Combine(effectiveDropFolder, uniqueFolderName);
                plannedDirectoryCopies?.Add(new PlannedDirectoryCopy(item.HostPath, guestDestRoot));
                return CreateFolderExplorerLaunchDescriptor(guestDestRoot);
            }

            if (restoringSavedState)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestoreDirectory"));
            }

            bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
            string uniqueMappedFolder = AllocateUniqueDropEntryName(
                item.HostPath,
                isDirectory: true,
                usedEntryNames);
            string guestMountPointDir = Path.Combine(effectiveDropFolder, uniqueMappedFolder);
            HcsPlan9ShareFlags incomingFlags = isReadOnly
                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                : HcsPlan9ShareFlags.AllowSubPaths;

            var incomingShare = new HcsPlan9Share(
                Name: "incoming",
                AccessName: "Incoming",
                Path: item.HostPath,
                Port: SandvisorConstants.Plan9Port,
                Flags: (int)incomingFlags);

            plannedMounts.Add(new PlannedShareMount(
                RuleId: null,
                Share: incomingShare,
                GuestMountPoint: guestMountPointDir,
                ReadOnly: isReadOnly,
                AddAtRuntime: true,
                IsExtraShare: true,
                ConfiguredHostPath: item.HostPath));

            return BuildGuestLaunchDescriptor(item.HostPath, isDirectory: true, guestMountPointDir, arguments);
        }

        int batchShareIndex = 0;
        string? aggregatedMountPoint = null;
        HashSet<string>? usedVirtualMappedNames = null;

        for (int i = 0; i < effectiveTargets.Count; i++)
        {
            ResolvedTargetItem item = effectiveTargets[i];

            if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
            {
                if (restoringSavedState)
                {
                    throw new InvalidOperationException(
                        SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestoreDirectory"));
                }

                bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestMountPoint = Path.Combine(effectiveDropFolder, uniqueFolderName);
                batchShareIndex++;
                HcsPlan9ShareFlags shareFlags = isReadOnly
                    ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                    : HcsPlan9ShareFlags.AllowSubPaths;

                var batchShare = new HcsPlan9Share(
                    Name: string.Create(CultureInfo.InvariantCulture, $"drop-{batchShareIndex}"),
                    AccessName: string.Create(CultureInfo.InvariantCulture, $"DropDir{batchShareIndex}"),
                    Path: item.HostPath,
                    Port: SandvisorConstants.Plan9Port,
                    Flags: (int)shareFlags);

                plannedMounts.Add(new PlannedShareMount(
                    RuleId: null,
                    Share: batchShare,
                    GuestMountPoint: guestMountPoint,
                    ReadOnly: isReadOnly,
                    AddAtRuntime: true,
                    IsExtraShare: true,
                    ConfiguredHostPath: item.HostPath));
            }
            else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
            {
                string uniqueFolderName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: true,
                    usedEntryNames);
                string guestDestRoot = Path.Combine(effectiveDropFolder, uniqueFolderName);
                plannedDirectoryCopies?.Add(new PlannedDirectoryCopy(item.HostPath, guestDestRoot));
            }
            else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
            {
                if (aggregatedMountPoint is null)
                {
                    string uniqueAggFolder = AllocateUniqueDropEntryName(
                        AggregatedMappedFilesFolderName,
                        isDirectory: true,
                        usedEntryNames);
                    aggregatedMountPoint = Path.Combine(effectiveDropFolder, uniqueAggFolder);
                    usedVirtualMappedNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                }

                string uniqueVirtualFile = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedVirtualMappedNames!);
                string shareId = $"vmap-{Guid.NewGuid().ToString("N")[..8]}";
                plannedVirtualMounts?.Add(new PlannedVirtualFileMount(
                    ShareId: shareId,
                    ShareAccessName: AggregatedMappedFilesShareAccessName,
                    VirtualFileName: uniqueVirtualFile,
                    HostFilePath: item.HostPath,
                    GuestMountPoint: aggregatedMountPoint,
                    IsProfileRule: false,
                    ConfiguredHostPath: item.HostPath));
            }
            else
            {
                string uniqueFileName = AllocateUniqueDropEntryName(
                    item.HostPath,
                    isDirectory: false,
                    usedEntryNames);
                string guestDestination = Path.Combine(effectiveDropFolder, uniqueFileName);
                plannedCopies.Add(new PlannedSingleCopyFile(item.HostPath, guestDestination));
            }
        }

        return CreateFolderExplorerLaunchDescriptor(effectiveDropFolder);
    }

    internal static string SanitizeShortId(string raw)
    {
        var sb = new StringBuilder(Math.Min(16, raw.Length));
        for (int i = 0; i < raw.Length && sb.Length < 12; i++)
        {
            if (char.IsAsciiLetterOrDigit(raw[i]))
            {
                sb.Append(char.ToLowerInvariant(raw[i]));
            }
        }

        return sb.Length > 0 ? sb.ToString() : Guid.NewGuid().ToString("N")[..8];
    }

    internal static bool ShouldTrackInteractiveShellChildren(
        IReadOnlyList<string> targetPaths,
        GuestLaunchDescriptor launchDescriptor)
    {
        ArgumentNullException.ThrowIfNull(launchDescriptor);

        // Empty-target interactive user sandboxes open Explorer so users can launch apps from Desktop/Start Menu.
        if (targetPaths.Count == 0)
        {
            return string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
                || IsExplorerExecutablePath(launchDescriptor.ExecutablePath);
        }

        // Multiple targets open the guest drop folder in Explorer so the user can launch items inside.
        if (targetPaths.Count > 1)
        {
            return true;
        }

        string singleTarget = targetPaths[0];
        if (Directory.Exists(singleTarget))
        {
            return true;
        }

        // Explicit Explorer folder launch (including synthetic paths without host directory existence).
        if (!string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            && IsExplorerExecutablePath(launchDescriptor.ExecutablePath)
            && !string.IsNullOrWhiteSpace(launchDescriptor.Arguments))
        {
            return true;
        }

        string pathForExtension = !string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            ? launchDescriptor.ExecutablePath
            : !string.IsNullOrWhiteSpace(launchDescriptor.FilePath)
                ? launchDescriptor.FilePath
                : singleTarget;

        return !IsDirectExecutableExtension(Path.GetExtension(pathForExtension));
    }

    internal static List<string> BuildWatchLaunchPaths(
        GuestLaunchDescriptor launchDescriptor,
        IReadOnlyList<PlannedSingleCopyFile> plannedCopies,
        IReadOnlyList<PlannedShareMount> plannedMounts,
        string? guestDropFolder = null,
        IReadOnlyList<PlannedDirectoryCopy>? plannedDirectoryCopies = null,
        IReadOnlyList<PlannedVirtualFileMount>? plannedVirtualMounts = null)
    {
        List<string> watchPaths = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        TryAddWatchPath(watchPaths, seen, launchDescriptor.ExecutablePath, excludeExplorer: true);
        TryAddWatchPath(watchPaths, seen, launchDescriptor.FilePath);

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            TryAddWatchPath(watchPaths, seen, plannedCopies[i].GuestDestinationPath);
        }

        if (plannedDirectoryCopies is { Count: > 0 })
        {
            // Register ONLY the root destination folder for copied directories to stay well within MaxWatchedPaths = 512.
            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                TryAddWatchPath(watchPaths, seen, plannedDirectoryCopies[i].GuestDestinationRoot);
            }
        }

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            TryAddWatchPath(watchPaths, seen, plannedMounts[i].GuestMountPoint);
        }

        if (plannedVirtualMounts is { Count: > 0 })
        {
            for (int i = 0; i < plannedVirtualMounts.Count; i++)
            {
                TryAddWatchPath(watchPaths, seen, plannedVirtualMounts[i].GuestMountPoint);
            }
        }

        TryAddWatchPath(watchPaths, seen, guestDropFolder);

        return watchPaths;
    }

    internal static GuestLaunchDescriptor CreateDefaultExplorerLaunchDescriptor()
    {
        return new GuestLaunchDescriptor(
            ExecutablePath: ExplorerExecutablePath,
            FilePath: null,
            WorkingDirectory: DefaultExplorerWorkingDirectory,
            Arguments: null);
    }

    internal static GuestLaunchDescriptor CreateFolderExplorerLaunchDescriptor(string guestFolderPath)
    {
        return new GuestLaunchDescriptor(
            ExecutablePath: ExplorerExecutablePath,
            FilePath: null,
            WorkingDirectory: guestFolderPath,
            Arguments: $"\"{guestFolderPath}\"");
    }

    internal static GuestLaunchDescriptor BuildGuestLaunchDescriptor(
        string hostTargetPath,
        bool isDirectory,
        string guestRootFolder,
        string? arguments,
        string? guestFileNameOverride = null)
    {
        if (isDirectory)
        {
            return new GuestLaunchDescriptor(
                ExecutablePath: ExplorerExecutablePath,
                FilePath: null,
                WorkingDirectory: guestRootFolder,
                Arguments: $"\"{guestRootFolder}\"");
        }

        string fileName = !string.IsNullOrWhiteSpace(guestFileNameOverride)
            ? guestFileNameOverride
            : Path.GetFileName(hostTargetPath);
        string guestTargetPath = Path.Combine(guestRootFolder, fileName);
        string extension = Path.GetExtension(fileName);

        bool isDirectExecutable = string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".com", StringComparison.OrdinalIgnoreCase);

        if (isDirectExecutable)
        {
            return new GuestLaunchDescriptor(
                ExecutablePath: guestTargetPath,
                FilePath: null,
                WorkingDirectory: guestRootFolder,
                Arguments: arguments);
        }

        return new GuestLaunchDescriptor(
            ExecutablePath: null,
            FilePath: guestTargetPath,
            WorkingDirectory: guestRootFolder,
            Arguments: arguments);
    }

    internal static string ResolveGuestDropFolder(
        string? defaultDropLocation,
        string? guestUsername = null,
        string? guestUserProfilePath = null)
    {
        string effectiveUser = NormalizeGuestUsername(guestUsername);
        string? validatedProfileRoot = TryValidateGuestUserProfilePath(guestUserProfilePath, effectiveUser);
        string profileRoot = validatedProfileRoot ?? $@"C:\Users\{effectiveUser}";

        return string.Equals(defaultDropLocation?.Trim(), "downloads", StringComparison.OrdinalIgnoreCase)
            ? $@"{profileRoot}\Downloads"
            : $@"{profileRoot}\Desktop";
    }

    internal static string? TryValidateGuestUserProfilePath(string? rawProfilePath, string? guestUsername)
    {
        if (string.IsNullOrWhiteSpace(rawProfilePath))
        {
            return null;
        }

        const int MaxWin32PathChars = 260;
        const string UsersPrefix = @"Users\";

        for (int i = 0; i < rawProfilePath.Length; i++)
        {
            char ch = rawProfilePath[i];
            if (char.IsControl(ch) || ch is '"' or '/' or '*' or '?' or '<' or '>' or '|' or ';')
            {
                return null;
            }
        }

        string trimmed = rawProfilePath.Trim();
        if (trimmed.EndsWith('\\'))
        {
            trimmed = trimmed.TrimEnd('\\');
        }

        if (trimmed.Length < 3 + UsersPrefix.Length + 1
            || trimmed.Length > MaxWin32PathChars
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || trimmed[2] != '\\')
        {
            return null;
        }

        // Reject NTFS Alternate Data Streams or additional colons past the drive prefix.
        if (trimmed.IndexOf(':', 2) >= 0)
        {
            return null;
        }

        ReadOnlySpan<char> afterDrive = trimmed.AsSpan(3);
        if (!afterDrive.StartsWith(UsersPrefix, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        ReadOnlySpan<char> folderSegment = afterDrive[UsersPrefix.Length..];
        if (folderSegment.IsEmpty
            || folderSegment.Contains('\\')
            || folderSegment.ContainsAny(s_invalidGuestUsernameChars)
            || folderSegment[0] is ' ' or '.'
            || folderSegment[^1] is ' ' or '.'
            || folderSegment.Equals("Public", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("Default", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("Default User", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("All Users", StringComparison.OrdinalIgnoreCase)
            || folderSegment.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        string effectiveUser = NormalizeGuestUsername(guestUsername);
        if (!folderSegment.Equals(effectiveUser, StringComparison.OrdinalIgnoreCase))
        {
            if (folderSegment.Length <= effectiveUser.Length + 1
                || !folderSegment.StartsWith(effectiveUser, StringComparison.OrdinalIgnoreCase)
                || folderSegment[effectiveUser.Length] != '.')
            {
                return null;
            }

            ReadOnlySpan<char> suffix = folderSegment[(effectiveUser.Length + 1)..];
            if (suffix.IsEmpty || suffix[0] == '.' || suffix[^1] == '.')
            {
                return null;
            }

            for (int i = 0; i < suffix.Length; i++)
            {
                char ch = suffix[i];
                if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_' or '.'))
                {
                    return null;
                }

                if (ch == '.' && i + 1 < suffix.Length && suffix[i + 1] == '.')
                {
                    return null;
                }
            }
        }

        return trimmed;
    }

    internal static GuestLaunchDescriptor RebasePlannedDeliveryAndLaunch(
        string oldDropFolder,
        string newDropFolder,
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        List<PlannedDirectoryCopy> plannedDirectoryCopies,
        List<PlannedVirtualFileMount> plannedVirtualMounts,
        GuestLaunchDescriptor launchDescriptor)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(oldDropFolder);
        ArgumentException.ThrowIfNullOrWhiteSpace(newDropFolder);
        ArgumentNullException.ThrowIfNull(plannedMounts);
        ArgumentNullException.ThrowIfNull(plannedCopies);
        ArgumentNullException.ThrowIfNull(plannedDirectoryCopies);
        ArgumentNullException.ThrowIfNull(plannedVirtualMounts);
        ArgumentNullException.ThrowIfNull(launchDescriptor);

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            if (!plannedMounts[i].IsExtraShare)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedMounts[i].GuestMountPoint, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedMounts[i].GuestMountPoint, StringComparison.Ordinal))
            {
                plannedMounts[i] = plannedMounts[i] with { GuestMountPoint = rebased };
            }
        }

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            if (plannedCopies[i].HasExplicitGuestPath)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedCopies[i].GuestDestinationPath, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedCopies[i].GuestDestinationPath, StringComparison.Ordinal))
            {
                plannedCopies[i] = plannedCopies[i] with { GuestDestinationPath = rebased };
            }
        }

        for (int i = 0; i < plannedDirectoryCopies.Count; i++)
        {
            if (plannedDirectoryCopies[i].HasExplicitGuestPath)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedDirectoryCopies[i].GuestDestinationRoot, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedDirectoryCopies[i].GuestDestinationRoot, StringComparison.Ordinal))
            {
                plannedDirectoryCopies[i] = plannedDirectoryCopies[i] with { GuestDestinationRoot = rebased };
            }
        }

        for (int i = 0; i < plannedVirtualMounts.Count; i++)
        {
            if (plannedVirtualMounts[i].IsProfileRule)
            {
                continue;
            }

            string rebased = TryRebasePathUnderPrefix(plannedVirtualMounts[i].GuestMountPoint, oldDropFolder, newDropFolder);
            if (!string.Equals(rebased, plannedVirtualMounts[i].GuestMountPoint, StringComparison.Ordinal))
            {
                plannedVirtualMounts[i] = plannedVirtualMounts[i] with { GuestMountPoint = rebased };
            }
        }

        string? rebasedExecutable = string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            ? launchDescriptor.ExecutablePath
            : TryRebasePathUnderPrefix(launchDescriptor.ExecutablePath, oldDropFolder, newDropFolder);
        string? rebasedFilePath = string.IsNullOrWhiteSpace(launchDescriptor.FilePath)
            ? launchDescriptor.FilePath
            : TryRebasePathUnderPrefix(launchDescriptor.FilePath, oldDropFolder, newDropFolder);
        string? rebasedWorkingDir = string.IsNullOrWhiteSpace(launchDescriptor.WorkingDirectory)
            ? launchDescriptor.WorkingDirectory
            : TryRebasePathUnderPrefix(launchDescriptor.WorkingDirectory, oldDropFolder, newDropFolder);
        string? rebasedArguments = launchDescriptor.Arguments;

        if (!string.IsNullOrWhiteSpace(launchDescriptor.ExecutablePath)
            && IsExplorerExecutablePath(launchDescriptor.ExecutablePath)
            && !string.IsNullOrWhiteSpace(launchDescriptor.WorkingDirectory)
            && !string.IsNullOrWhiteSpace(rebasedWorkingDir)
            && !string.Equals(rebasedWorkingDir, launchDescriptor.WorkingDirectory, StringComparison.Ordinal)
            && string.Equals(launchDescriptor.Arguments, $"\"{launchDescriptor.WorkingDirectory}\"", StringComparison.OrdinalIgnoreCase))
        {
            rebasedArguments = $"\"{rebasedWorkingDir}\"";
        }

        return launchDescriptor with
        {
            ExecutablePath = rebasedExecutable,
            FilePath = rebasedFilePath,
            WorkingDirectory = rebasedWorkingDir,
            Arguments = rebasedArguments,
        };
    }

    internal static string AllocateUniqueDropEntryName(
        string hostPath,
        bool isDirectory,
        HashSet<string> usedNames)
    {
        string trimmed = Path.TrimEndingDirectorySeparator(hostPath);
        string leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            leaf = trimmed.Length > 0 && char.IsLetter(trimmed[0])
                ? $"Drive_{char.ToUpperInvariant(trimmed[0])}"
                : (isDirectory ? "Folder" : "File");
        }

        if (usedNames.Add(leaf))
        {
            return leaf;
        }

        string stem;
        string extension;
        if (isDirectory)
        {
            stem = leaf;
            extension = string.Empty;
        }
        else
        {
            stem = Path.GetFileNameWithoutExtension(leaf);
            extension = Path.GetExtension(leaf);
            if (string.IsNullOrEmpty(stem))
            {
                stem = leaf;
                extension = string.Empty;
            }
        }

        for (int suffix = 2; ; suffix++)
        {
            string candidate = string.Create(CultureInfo.InvariantCulture, $"{stem} ({suffix}){extension}");
            if (usedNames.Add(candidate))
            {
                return candidate;
            }
        }
    }

    internal static List<(string Path, FileDeliveryMode RequestedMode)> CollectRequestedTargets(LaunchSandboxRequest launchRequest)
    {
        List<(string Path, FileDeliveryMode RequestedMode)> results = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAddEntry(string? rawPath, FileDeliveryMode mode)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                return;
            }

            string cleaned = rawPath.Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(cleaned))
            {
                return;
            }

            string normalized = Path.TrimEndingDirectorySeparator(SafeHostFileAccess.ValidateCallerHostPathSyntax(cleaned));
            if (seen.Add(normalized))
            {
                if (results.Count >= MaxLaunchTargets)
                {
                    throw new ArgumentOutOfRangeException(
                        nameof(launchRequest),
                        string.Create(
                            CultureInfo.InvariantCulture,
                            $"At most {MaxLaunchTargets} launch targets are supported per request."));
                }

                results.Add((normalized, mode));
            }
        }

        if (launchRequest.TargetEntries is { Count: > 0 })
        {
            if (launchRequest.TargetEntries.Count > MaxLaunchTargets * 4)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(launchRequest),
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"At most {MaxLaunchTargets} launch targets are supported per request."));
            }

            for (int i = 0; i < launchRequest.TargetEntries.Count; i++)
            {
                TargetDeliveryEntry entry = launchRequest.TargetEntries[i];
                if (entry is not null)
                {
                    TryAddEntry(entry.HostPath, entry.DeliveryMode);
                }
            }

            return results;
        }

        TryAddEntry(launchRequest.TargetPath, launchRequest.DeliveryMode);

        if (launchRequest.AdditionalTargetPaths is { Count: > 0 })
        {
            if (launchRequest.AdditionalTargetPaths.Count > MaxLaunchTargets * 4)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(launchRequest),
                    string.Create(
                        CultureInfo.InvariantCulture,
                        $"At most {MaxLaunchTargets} launch targets are supported per request."));
            }

            for (int i = 0; i < launchRequest.AdditionalTargetPaths.Count; i++)
            {
                TryAddEntry(launchRequest.AdditionalTargetPaths[i], launchRequest.DeliveryMode);
            }
        }

        return results;
    }

    internal static bool HasAnyDirectoryMapTarget(IReadOnlyList<ResolvedTargetItem> targets)
    {
        for (int i = 0; i < targets.Count; i++)
        {
            if (targets[i].IsDirectory
                && targets[i].EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
            {
                return true;
            }
        }

        return false;
    }

    internal static bool HasAnyCopyTarget(List<ResolvedTargetItem> targets)
    {
        for (int i = 0; i < targets.Count; i++)
        {
            if (targets[i].EffectiveMode == FileDeliveryMode.Copy)
            {
                return true;
            }
        }

        return false;
    }

    internal static HashSet<string> CreateSeededDropEntryNames(
        List<PlannedShareMount> plannedMounts,
        List<PlannedSingleCopyFile> plannedCopies,
        string guestDropFolder,
        List<PlannedDirectoryCopy>? plannedDirectoryCopies = null,
        List<PlannedVirtualFileMount>? plannedVirtualMounts = null)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string normalizedDropFolder = Path.TrimEndingDirectorySeparator(guestDropFolder.Trim());

        for (int i = 0; i < plannedMounts.Count; i++)
        {
            TryAddMatchingLeafName(plannedMounts[i].GuestMountPoint, normalizedDropFolder, used);
        }

        for (int i = 0; i < plannedCopies.Count; i++)
        {
            TryAddMatchingLeafName(plannedCopies[i].GuestDestinationPath, normalizedDropFolder, used);
        }

        if (plannedDirectoryCopies is { Count: > 0 })
        {
            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                TryAddMatchingLeafName(plannedDirectoryCopies[i].GuestDestinationRoot, normalizedDropFolder, used);
            }
        }

        if (plannedVirtualMounts is { Count: > 0 })
        {
            for (int i = 0; i < plannedVirtualMounts.Count; i++)
            {
                TryAddMatchingLeafName(plannedVirtualMounts[i].GuestMountPoint, normalizedDropFolder, used);
            }
        }

        return used;
    }

    internal static HashSet<string> CreateSeededDropEntryNames(
        IReadOnlyList<string> occupiedMountPoints,
        IReadOnlyList<string> deliveredDropPaths,
        string guestDropFolder)
    {
        var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string normalizedDropFolder = Path.TrimEndingDirectorySeparator(guestDropFolder.Trim());

        AddMatchingLeafNames(occupiedMountPoints, normalizedDropFolder, used);
        AddMatchingLeafNames(deliveredDropPaths, normalizedDropFolder, used);

        return used;
    }

    internal static string DeriveDisplayName(IReadOnlyList<string> targetPaths, string fallbackTemplateName)
    {
        if (targetPaths.Count == 0)
        {
            return fallbackTemplateName;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(targetPaths[0]);
        string leaf = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(leaf))
        {
            return targetPaths.Count > 1
                ? string.Create(CultureInfo.InvariantCulture, $"{fallbackTemplateName} (+{targetPaths.Count - 1})")
                : fallbackTemplateName;
        }

        return targetPaths.Count > 1
            ? string.Create(CultureInfo.InvariantCulture, $"{leaf} (+{targetPaths.Count - 1})")
            : leaf;
    }

    private static bool IsDirectExecutableExtension(string? extension)
    {
        if (string.IsNullOrWhiteSpace(extension))
        {
            return false;
        }

        return string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".com", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".scr", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".msi", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".bat", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".cmd", StringComparison.OrdinalIgnoreCase)
            || string.Equals(extension, ".ps1", StringComparison.OrdinalIgnoreCase);
    }

    internal static void TryAddWatchPath(
        List<string> paths,
        HashSet<string> seen,
        string? rawPath,
        bool excludeExplorer = false)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return;
        }

        string cleaned = rawPath.Trim().Trim('"');
        if (cleaned.Length == 0)
        {
            return;
        }

        if (excludeExplorer && IsExplorerExecutablePath(cleaned))
        {
            return;
        }

        if (seen.Add(cleaned))
        {
            paths.Add(cleaned);
        }
    }

    private static bool IsExplorerExecutablePath(string path)
    {
        if (string.Equals(path, ExplorerExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string fileName = Path.GetFileName(path);
        return string.Equals(fileName, "explorer.exe", StringComparison.OrdinalIgnoreCase);
    }

    internal static string NormalizeGuestUsername(string? guestUsername)
    {
        string trimmedUser = guestUsername?.Trim() ?? string.Empty;
        return trimmedUser.Length > 0
            && !trimmedUser.AsSpan().ContainsAny(s_invalidGuestUsernameChars)
            && trimmedUser is not ("." or "..")
            ? trimmedUser
            : SandvisorConstants.DefaultGuestUsername;
    }

    internal static string TryRebasePathUnderPrefix(string candidatePath, string oldPrefix, string newPrefix)
    {
        if (string.IsNullOrWhiteSpace(candidatePath))
        {
            return candidatePath;
        }

        string normalizedOld = Path.TrimEndingDirectorySeparator(oldPrefix.Trim());
        string normalizedNew = Path.TrimEndingDirectorySeparator(newPrefix.Trim());
        string trimmedCandidate = candidatePath.Trim();
        string trimmedCandidateNoSlash = Path.TrimEndingDirectorySeparator(trimmedCandidate);

        if (string.Equals(trimmedCandidateNoSlash, normalizedOld, StringComparison.OrdinalIgnoreCase))
        {
            return normalizedNew;
        }

        if (trimmedCandidate.Length > normalizedOld.Length
            && trimmedCandidate.StartsWith(normalizedOld, StringComparison.OrdinalIgnoreCase)
            && trimmedCandidate[normalizedOld.Length] == '\\')
        {
            return string.Concat(normalizedNew, trimmedCandidate.AsSpan(normalizedOld.Length));
        }

        return candidatePath;
    }

    private static void AddMatchingLeafNames(
        IReadOnlyList<string> guestPaths,
        string normalizedDropFolder,
        HashSet<string> used)
    {
        for (int i = 0; i < guestPaths.Count; i++)
        {
            TryAddMatchingLeafName(guestPaths[i], normalizedDropFolder, used);
        }
    }

    private static void TryAddMatchingLeafName(
        string guestPath,
        string normalizedDropFolder,
        HashSet<string> used)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return;
        }

        string entryPath = Path.TrimEndingDirectorySeparator(guestPath.Trim());
        string? parentDir = Path.GetDirectoryName(entryPath);
        if (!string.IsNullOrWhiteSpace(parentDir)
            && string.Equals(
                Path.TrimEndingDirectorySeparator(parentDir),
                normalizedDropFolder,
                StringComparison.OrdinalIgnoreCase))
        {
            string leaf = Path.GetFileName(entryPath);
            if (!string.IsNullOrWhiteSpace(leaf))
            {
                used.Add(leaf);
            }
        }
    }

    private static void CollectSingleCopyFiles(
        SharedFolderRule rule,
        string defaultDropFolder,
        List<PlannedSingleCopyFile> plannedCopies,
        CallerIdentityInfo? caller = null)
    {
        bool hasExplicitGuestPath = !string.IsNullOrWhiteSpace(rule.GuestMountPath);
        string destinationBase = hasExplicitGuestPath
            ? rule.GuestMountPath!.Trim()
            : defaultDropFolder;

        string validatedHostPath = caller is not null
            ? SafeHostFileAccess.ValidateCallerHostPathSyntax(rule.HostPath)
            : Path.GetFullPath(rule.HostPath);

        void Collect()
        {
            if (File.Exists(validatedHostPath))
            {
                string fileName = Path.GetFileName(validatedHostPath);
                plannedCopies.Add(new PlannedSingleCopyFile(
                    validatedHostPath,
                    Path.Combine(destinationBase, fileName),
                    hasExplicitGuestPath));
                return;
            }

            if (!Directory.Exists(validatedHostPath))
            {
                return;
            }

            foreach (string file in Directory.EnumerateFiles(validatedHostPath, "*", SearchOption.AllDirectories))
            {
                string relative = Path.GetRelativePath(validatedHostPath, file);
                plannedCopies.Add(new PlannedSingleCopyFile(
                    file,
                    Path.Combine(destinationBase, relative),
                    hasExplicitGuestPath));
            }
        }

        if (caller is not null)
        {
            ProcessTokenHelper.RunAsCaller(caller, Collect);
        }
        else
        {
            Collect();
        }
    }
}
