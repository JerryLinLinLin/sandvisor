using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Software;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Discovers launchable Windows GUI application entry points inside a guest VM from
/// Start Menu <c>.lnk</c> shortcuts (via Native AOT <see cref="ShellShortcutWriter"/>) and
/// installed MSIX/AppX Start Apps (<c>shell:AppsFolder\&lt;AUMID&gt;</c>).
/// </summary>
internal static class GuestAppLaunchResolver
{
    private const int MaxStartMenuShortcuts = 400;
    private const int MaxStartMenuDepth = 4;

    internal static async Task<(IReadOnlyList<DiscoveredStartApp> Apps, bool IsIncomplete)> DiscoverStartAppsAsync(
        GuestCommandExecutor commandExecutor,
        string guestUsername,
        string? guestPassword,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes,
        CancellationToken cancellationToken)
    {
        var discovered = new List<DiscoveredStartApp>();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool isIncomplete = false;

        if (OperatingSystem.IsWindows())
        {
            string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
            ScanShortcutDirectory(commonPrograms, profileRoot, excludedPrefixes, discovered, seenKeys);

            if (!string.IsNullOrWhiteSpace(profileRoot))
            {
                string userPrograms = Path.Combine(
                    profileRoot,
                    "AppData",
                    "Roaming",
                    "Microsoft",
                    "Windows",
                    "Start Menu",
                    "Programs");
                ScanShortcutDirectory(userPrograms, profileRoot, excludedPrefixes, discovered, seenKeys);
            }

            if (!string.IsNullOrEmpty(guestPassword))
            {
                isIncomplete = !await TryAppendAppxStartAppsAsync(
                    commandExecutor,
                    guestUsername,
                    guestPassword,
                    discovered,
                    seenKeys,
                    cancellationToken).ConfigureAwait(false);
            }
        }

        return (discovered, isIncomplete);
    }

    internal static IReadOnlyList<DiscoveredStartApp> DiscoverStartMenuShortcutsFromDirectories(
        IEnumerable<string> startMenuRoots,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes = null)
    {
        var discovered = new List<DiscoveredStartApp>();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string root in startMenuRoots)
        {
            ScanShortcutDirectory(root, profileRoot, excludedPrefixes, discovered, seenKeys);
        }

        return discovered;
    }

    internal static DiscoveredStartApp? MatchDiscoveredApp(
        string displayName,
        string? wingetId,
        string? installLocation,
        string? displayIconPath,
        string profileRoot,
        IReadOnlyList<DiscoveredStartApp> discovered)
    {
        string? expandedIcon = GuestSoftwareManager.TryParseDisplayIcon(displayIconPath, profileRoot, out string? parsedIcon, out _)
            ? parsedIcon
            : null;
        return StartShortcutMatcher.MatchDiscoveredApp(
            displayName,
            wingetId,
            string.IsNullOrWhiteSpace(installLocation)
                ? null
                : GuestSoftwareManager.ExpandGuestEnvironmentVariables(installLocation, profileRoot),
            expandedIcon,
            discovered);
    }

    internal static async Task<ResolveGuestAppLaunchResult> ResolveSingleAppAsync(
        GuestCommandExecutor commandExecutor,
        ResolveGuestAppLaunchRequest request,
        string profileRoot,
        CancellationToken cancellationToken)
    {
        (IReadOnlyList<DiscoveredStartApp> discovered, bool isIncomplete) = await DiscoverStartAppsAsync(
            commandExecutor,
            request.GuestUsername,
            request.GuestPassword,
            profileRoot,
            request.ExcludedGuestPrefixes,
            cancellationToken).ConfigureAwait(false);

        string displayName = !string.IsNullOrWhiteSpace(request.DisplayName)
            ? request.DisplayName.Trim()
            : request.WingetId?.Trim() ?? string.Empty;

        DiscoveredStartApp? matched = MatchDiscoveredApp(
            displayName: displayName,
            wingetId: request.WingetId,
            installLocation: null,
            displayIconPath: null,
            profileRoot: profileRoot,
            discovered: discovered);

        if (matched is not null)
        {
            return new ResolveGuestAppLaunchResult(
                Found: true,
                LaunchTarget: matched.LaunchTarget);
        }

        return new ResolveGuestAppLaunchResult(
            Found: false,
            LaunchTarget: null,
            DiagnosticMessage: $"No launchable Start Menu shortcut or AppX entry matched '{displayName}'.",
            IsIncomplete: isIncomplete);
    }

    private static void ScanShortcutDirectory(
        string rootDir,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes,
        List<DiscoveredStartApp> target,
        HashSet<string> seenKeys)
    {
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
        {
            return;
        }

        var stack = new Stack<(string Dir, int Depth)>();
        stack.Push((rootDir, 0));

        while (stack.Count > 0 && target.Count < MaxStartMenuShortcuts)
        {
            (string currentDir, int depth) = stack.Pop();
            try
            {
                foreach (string lnkPath in Directory.EnumerateFiles(currentDir, "*.lnk", SearchOption.TopDirectoryOnly))
                {
                    if (target.Count >= MaxStartMenuShortcuts)
                    {
                        break;
                    }

                    TryAddShortcutCandidate(lnkPath, profileRoot, excludedPrefixes, target, seenKeys);
                }

                if (depth < MaxStartMenuDepth)
                {
                    foreach (string subDir in Directory.EnumerateDirectories(currentDir))
                    {
                        string folderName = Path.GetFileName(subDir);
                        if (StartShortcutMatcher.IsSkippedStartMenuFolder(folderName))
                        {
                            continue;
                        }

                        stack.Push((subDir, depth + 1));
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static void TryAddShortcutCandidate(
        string lnkPath,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes,
        List<DiscoveredStartApp> target,
        HashSet<string> seenKeys)
    {
        string displayName = Path.GetFileNameWithoutExtension(lnkPath)?.Trim() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(displayName) || StartShortcutMatcher.IsIgnoredShortcutName(displayName))
        {
            return;
        }

        if (!ShellShortcutWriter.TryReadShortcut(lnkPath, out ShellShortcutInfo? info) || info is null)
        {
            return;
        }

        string resolvedTarget = string.IsNullOrWhiteSpace(info.TargetPath)
            ? string.Empty
            : GuestSoftwareManager.ExpandGuestEnvironmentVariables(info.TargetPath, profileRoot);

        if (string.IsNullOrWhiteSpace(resolvedTarget))
        {
            return;
        }

        if (StartShortcutMatcher.IsExcludedPath(resolvedTarget, excludedPrefixes) || StartShortcutMatcher.IsExcludedPath(lnkPath, excludedPrefixes))
        {
            return;
        }

        if (StartShortcutMatcher.IsIgnoredShortcutTarget(resolvedTarget))
        {
            return;
        }

        string dedupKey = $"lnk|{displayName}|{resolvedTarget}|{info.Arguments ?? string.Empty}";
        if (!seenKeys.Add(dedupKey))
        {
            return;
        }

        string? iconSource = !string.IsNullOrWhiteSpace(info.IconLocation)
            ? GuestSoftwareManager.ExpandGuestEnvironmentVariables(info.IconLocation, profileRoot)
            : resolvedTarget;

        // Store the Start Menu .lnk path directly as GuestAppLaunchKind.Shortcut with Arguments = null and
        // WorkingDirectory = null because GuestProcessStarter reads and expands the .lnk file's own
        // arguments and working directory in the interactive guest session at launch time.
        var launchTarget = new GuestAppLaunchTarget(
            Kind: GuestAppLaunchKind.Shortcut,
            Target: lnkPath,
            Arguments: null,
            WorkingDirectory: null);

        target.Add(new DiscoveredStartApp(
            DisplayName: displayName,
            LaunchTarget: launchTarget,
            ResolvedTargetExecutablePath: resolvedTarget,
            IconSourcePath: iconSource,
            IconIndex: info.IconIndex,
            IsAppx: false));
    }

    private static async Task<bool> TryAppendAppxStartAppsAsync(
        GuestCommandExecutor commandExecutor,
        string guestUsername,
        string guestPassword,
        List<DiscoveredStartApp> target,
        HashSet<string> seenKeys,
        CancellationToken cancellationToken)
    {
        try
        {
            GuestCommandExecutor.BufferedExecResult res = await commandExecutor.RunBufferedAsync(
                commandArgs:
                [
                    "Get-StartApps | Where-Object { $_.AppID -like '*!*' } | ForEach-Object { ($_.Name -replace '[\\r\\n\\t]+',' ') + \"`t\" + $_.AppID }",
                ],
                guestUsername: guestUsername,
                guestPassword: guestPassword,
                elevated: false,
                shell: ExecShellModes.PowerShell,
                timeoutSeconds: 15,
                maxOutputKb: 256,
                preferInteractiveSession: true,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            if (res.ExitCode != 0 || res.TimedOut || res.Canceled)
            {
                return false;
            }

            string[] lines = res.Stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length && target.Count < MaxStartMenuShortcuts; i++)
            {
                int tab = lines[i].IndexOf('\t');
                if (tab <= 0 || tab + 1 >= lines[i].Length)
                {
                    continue;
                }

                string name = lines[i][..tab].Trim();
                string aumid = lines[i][(tab + 1)..].Trim();
                if (string.IsNullOrWhiteSpace(name)
                    || string.IsNullOrWhiteSpace(aumid)
                    || !aumid.Contains('!', StringComparison.Ordinal)
                    || StartShortcutMatcher.IsIgnoredShortcutName(name))
                {
                    continue;
                }

                if (!seenKeys.Add($"appx|{aumid}"))
                {
                    continue;
                }

                target.Add(new DiscoveredStartApp(
                    DisplayName: name,
                    LaunchTarget: new GuestAppLaunchTarget(
                        Kind: GuestAppLaunchKind.AppxAumid,
                        Target: $@"shell:AppsFolder\{aumid}"),
                    ResolvedTargetExecutablePath: null,
                    IconSourcePath: null,
                    IconIndex: 0,
                    IsAppx: true));
            }

            return true;
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return false;
        }
    }
}
