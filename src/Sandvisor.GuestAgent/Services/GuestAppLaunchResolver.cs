using System.Text;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.GuestAgent.Services;

internal sealed record DiscoveredStartApp(
    string DisplayName,
    GuestAppLaunchTarget LaunchTarget,
    string? ResolvedTargetExecutablePath,
    string? IconSourcePath,
    int IconIndex,
    bool IsAppx);

/// <summary>
/// Discovers launchable Windows GUI application entry points inside a guest VM from
/// Start Menu <c>.lnk</c> shortcuts (via Native AOT <see cref="ShellShortcutWriter"/>) and
/// installed MSIX/AppX Start Apps (<c>shell:AppsFolder\&lt;AUMID&gt;</c>).
/// </summary>
internal static class GuestAppLaunchResolver
{
    private const int MaxStartMenuShortcuts = 400;
    private const int MaxStartMenuDepth = 4;

    private static readonly string[] s_ignoredShortcutNameTokens =
    [
        "uninstall",
        "remove ",
        "readme",
        "read me",
        "release notes",
        "changelog",
        "license",
        "licence",
        "manual",
        "documentation",
        "user guide",
        "help",
        "website",
        "homepage",
        "visit ",
        "support",
        "troubleshoot",
        "repair",
        "modify",
        "safe mode",
        "reset settings",
        "command prompt",
        "developer command prompt",
        "developer powershell",
        "x64 native tools",
        "x86 native tools",
        "卸载",
        "帮助",
        "说明文档",
        "自述",
        "アンインストール",
        "ヘルプ",
    ];

    private static readonly string[] s_ignoredTargetExtensions =
    [
        ".url",
        ".chm",
        ".hlp",
        ".htm",
        ".html",
        ".txt",
        ".md",
        ".pdf",
        ".rtf",
        ".doc",
        ".docx",
        ".msi",
        ".msc",
        ".cpl",
    ];

    private static readonly string[] s_ignoredTargetFileNamePrefixes =
    [
        "unins",
        "uninst",
        "uninstall",
        "msiexec",
        "hh.exe",
        "notepad.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "rundll32.exe",
        "regedit.exe",
    ];

    internal static async Task<IReadOnlyList<DiscoveredStartApp>> DiscoverStartAppsAsync(
        GuestCommandExecutor commandExecutor,
        string guestUsername,
        string? guestPassword,
        string profileRoot,
        IReadOnlyList<string>? excludedPrefixes,
        CancellationToken cancellationToken)
    {
        var discovered = new List<DiscoveredStartApp>();
        var seenKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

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
                await AppendAppxStartAppsBestEffortAsync(
                    commandExecutor,
                    guestUsername,
                    guestPassword,
                    discovered,
                    seenKeys,
                    cancellationToken).ConfigureAwait(false);
            }
        }

        return discovered;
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

    private static readonly string[] s_ignoredEntryDisplayNameSuffixes =
    [
        " update",
        " updater",
        " update helper",
        " maintenance service",
        " crash reporter",
    ];

    internal static bool IsBackgroundUpdaterDisplayName(string? displayName)
    {
        if (string.IsNullOrWhiteSpace(displayName))
        {
            return false;
        }

        string trimmed = displayName.Trim();
        for (int i = 0; i < s_ignoredEntryDisplayNameSuffixes.Length; i++)
        {
            if (trimmed.EndsWith(s_ignoredEntryDisplayNameSuffixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static DiscoveredStartApp? MatchDiscoveredApp(
        string displayName,
        string? wingetId,
        string? installLocation,
        string? displayIconPath,
        string profileRoot,
        IReadOnlyList<DiscoveredStartApp> discovered)
    {
        if (discovered.Count == 0 || IsBackgroundUpdaterDisplayName(displayName))
        {
            return null;
        }

        string normDisplay = NormalizeAppToken(displayName);
        string? expandedInstallDir = string.IsNullOrWhiteSpace(installLocation)
            ? null
            : NormalizeDirectoryPrefix(GuestSoftwareManager.ExpandGuestEnvironmentVariables(installLocation.Trim().Trim('"'), profileRoot));
        string? expandedIconExe = null;
        if (GuestSoftwareManager.TryParseDisplayIcon(displayIconPath, profileRoot, out string? parsedIcon, out _)
            && !string.IsNullOrWhiteSpace(parsedIcon)
            && parsedIcon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            expandedIconExe = parsedIcon.Trim();
        }

        string? wingetPackageSegment = null;
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            int dot = wingetId.LastIndexOf('.');
            wingetPackageSegment = NormalizeAppToken(dot >= 0 ? wingetId[(dot + 1)..] : wingetId);
        }

        DiscoveredStartApp? best = null;
        int bestScore = 0;

        for (int i = 0; i < discovered.Count; i++)
        {
            DiscoveredStartApp candidate = discovered[i];
            int score = ScoreCandidate(
                candidate,
                normDisplay,
                wingetId,
                wingetPackageSegment,
                expandedInstallDir,
                expandedIconExe);
            if (score > bestScore)
            {
                bestScore = score;
                best = candidate;
            }
        }

        return bestScore >= 40 ? best : null;
    }

    internal static async Task<ResolveGuestAppLaunchResult> ResolveSingleAppAsync(
        GuestCommandExecutor commandExecutor,
        ResolveGuestAppLaunchRequest request,
        string profileRoot,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<DiscoveredStartApp> discovered = await DiscoverStartAppsAsync(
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
            DiagnosticMessage: $"No launchable Start Menu shortcut or AppX entry matched '{displayName}'.");
    }

    private static int ScoreCandidate(
        DiscoveredStartApp candidate,
        string normDisplay,
        string? wingetId,
        string? wingetPackageSegment,
        string? expandedInstallDir,
        string? expandedIconExe)
    {
        int score = 0;
        string normCandidate = NormalizeAppToken(candidate.DisplayName);

        // Exact normalized display name match.
        if (!string.IsNullOrEmpty(normDisplay) && string.Equals(normDisplay, normCandidate, StringComparison.Ordinal))
        {
            score += 100;
        }
        else if (!string.IsNullOrEmpty(normDisplay) && !string.IsNullOrEmpty(normCandidate))
        {
            if (normDisplay.StartsWith(normCandidate, StringComparison.Ordinal)
                || normCandidate.StartsWith(normDisplay, StringComparison.Ordinal))
            {
                score += 65;
            }
            else if (normDisplay.Contains(normCandidate, StringComparison.Ordinal)
                || normCandidate.Contains(normDisplay, StringComparison.Ordinal))
            {
                if (Math.Min(normDisplay.Length, normCandidate.Length) >= 4)
                {
                    score += 45;
                }
            }
        }

        // Exact executable match with DisplayIcon.
        if (!string.IsNullOrWhiteSpace(expandedIconExe)
            && !string.IsNullOrWhiteSpace(candidate.ResolvedTargetExecutablePath)
            && string.Equals(expandedIconExe, candidate.ResolvedTargetExecutablePath, StringComparison.OrdinalIgnoreCase))
        {
            score += 90;
        }

        // Target executable sits inside the app's InstallLocation.
        if (!string.IsNullOrWhiteSpace(expandedInstallDir)
            && !string.IsNullOrWhiteSpace(candidate.ResolvedTargetExecutablePath)
            && candidate.ResolvedTargetExecutablePath.StartsWith(expandedInstallDir, StringComparison.OrdinalIgnoreCase))
        {
            score += 55;
        }

        // WinGet ID package segment match against shortcut name or AppX AUMID.
        if (!string.IsNullOrWhiteSpace(wingetPackageSegment) && wingetPackageSegment.Length >= 3)
        {
            if (string.Equals(normCandidate, wingetPackageSegment, StringComparison.Ordinal))
            {
                score += 75;
            }
            else if (candidate.IsAppx
                && candidate.LaunchTarget.Target.Contains(wingetPackageSegment, StringComparison.OrdinalIgnoreCase))
            {
                score += 60;
            }
        }

        if (!string.IsNullOrWhiteSpace(wingetId)
            && candidate.IsAppx
            && candidate.LaunchTarget.Target.Contains(wingetId, StringComparison.OrdinalIgnoreCase))
        {
            score += 80;
        }

        return score;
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
                        if (folderName.Equals("Startup", StringComparison.OrdinalIgnoreCase)
                            || folderName.Equals("Administrative Tools", StringComparison.OrdinalIgnoreCase)
                            || folderName.Equals("Windows System", StringComparison.OrdinalIgnoreCase)
                            || folderName.Equals("Windows Accessories", StringComparison.OrdinalIgnoreCase)
                            || folderName.Equals("Accessibility", StringComparison.OrdinalIgnoreCase)
                            || folderName.Equals("Maintenance", StringComparison.OrdinalIgnoreCase))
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
        if (string.IsNullOrWhiteSpace(displayName) || IsIgnoredShortcutName(displayName))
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

        if (IsExcludedPath(resolvedTarget, excludedPrefixes) || IsExcludedPath(lnkPath, excludedPrefixes))
        {
            return;
        }

        string ext = Path.GetExtension(resolvedTarget);
        for (int i = 0; i < s_ignoredTargetExtensions.Length; i++)
        {
            if (ext.Equals(s_ignoredTargetExtensions[i], StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        string fileName = Path.GetFileName(resolvedTarget);
        for (int i = 0; i < s_ignoredTargetFileNamePrefixes.Length; i++)
        {
            if (fileName.StartsWith(s_ignoredTargetFileNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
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

    internal static bool IsIgnoredExecutablePath(string? exePath)
    {
        if (string.IsNullOrWhiteSpace(exePath))
        {
            return true;
        }

        string fileName = Path.GetFileName(exePath.Trim());
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return true;
        }

        for (int i = 0; i < s_ignoredTargetFileNamePrefixes.Length; i++)
        {
            if (fileName.StartsWith(s_ignoredTargetFileNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return fileName.Contains("uninstall", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task AppendAppxStartAppsBestEffortAsync(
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

            if (res.ExitCode != 0 || string.IsNullOrWhiteSpace(res.Stdout))
            {
                return;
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
                    || IsIgnoredShortcutName(name))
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
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }
    }

    internal static bool IsIgnoredShortcutName(string name)
    {
        for (int i = 0; i < s_ignoredShortcutNameTokens.Length; i++)
        {
            if (name.Contains(s_ignoredShortcutNameTokens[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsExcludedPath(string path, IReadOnlyList<string>? excludedPrefixes)
    {
        if (excludedPrefixes is null || excludedPrefixes.Count == 0 || string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        for (int i = 0; i < excludedPrefixes.Count; i++)
        {
            string prefix = excludedPrefixes[i];
            if (!string.IsNullOrWhiteSpace(prefix)
                && path.Contains(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static string NormalizeAppToken(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char ch = raw[i];
            if (char.IsLetterOrDigit(ch))
            {
                sb.Append(char.ToLowerInvariant(ch));
            }
        }

        return sb.ToString();
    }

    private static string NormalizeDirectoryPrefix(string dir)
    {
        string trimmed = dir.TrimEnd('\\', '/');
        return trimmed.Length == 0 ? dir : trimmed + "\\";
    }
}
