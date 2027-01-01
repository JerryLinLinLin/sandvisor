using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

public sealed record DiscoveredStartApp(
    string DisplayName,
    GuestAppLaunchTarget LaunchTarget,
    string? ResolvedTargetExecutablePath,
    string? IconSourcePath,
    int IconIndex,
    bool IsAppx);

/// <summary>
/// Rules that decide which shortcuts are launchable apps and which installed program each one belongs to.
/// Shared by the in-guest scan and the host's read-only template disk scan.
/// </summary>
public static class StartShortcutMatcher
{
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

    private static readonly string[] s_skippedStartMenuFolders =
    [
        "Startup",
        "Administrative Tools",
        "Windows System",
        "Windows Accessories",
        "Accessibility",
        "Maintenance",
    ];

    private static readonly string[] s_ignoredEntryDisplayNameSuffixes =
    [
        " update",
        " updater",
        " update helper",
        " maintenance service",
        " crash reporter",
    ];

    public static bool IsBackgroundUpdaterDisplayName(string? displayName)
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

    /// <summary>
    /// Finds the shortcut or Start app that belongs to an installed program.
    /// <paramref name="expandedInstallLocation"/> and <paramref name="expandedDisplayIconPath"/> must already have
    /// their environment variables expanded against the guest.
    /// </summary>
    public static DiscoveredStartApp? MatchDiscoveredApp(
        string displayName,
        string? wingetId,
        string? expandedInstallLocation,
        string? expandedDisplayIconPath,
        IReadOnlyList<DiscoveredStartApp> discovered)
    {
        ArgumentNullException.ThrowIfNull(discovered);

        if (discovered.Count == 0 || IsBackgroundUpdaterDisplayName(displayName))
        {
            return null;
        }

        string normDisplay = NormalizeAppToken(displayName);
        string? expandedInstallDir = string.IsNullOrWhiteSpace(expandedInstallLocation)
            ? null
            : NormalizeDirectoryPrefix(expandedInstallLocation.Trim().Trim('"'));
        string? expandedIconExe = expandedDisplayIconPath is not null
            && expandedDisplayIconPath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
            ? expandedDisplayIconPath.Trim()
            : null;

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

    public static bool IsSkippedStartMenuFolder(string folderName)
    {
        for (int i = 0; i < s_skippedStartMenuFolders.Length; i++)
        {
            if (string.Equals(folderName, s_skippedStartMenuFolders[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// True when a shortcut opens a document, an uninstaller, or a Windows tool instead of an app.
    /// </summary>
    public static bool IsIgnoredShortcutTarget(string targetPath)
    {
        string extension = Path.GetExtension(targetPath);
        for (int i = 0; i < s_ignoredTargetExtensions.Length; i++)
        {
            if (string.Equals(extension, s_ignoredTargetExtensions[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return HasIgnoredTargetFileName(Path.GetFileName(targetPath));
    }

    public static bool IsIgnoredExecutablePath(string? exePath)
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

        return HasIgnoredTargetFileName(fileName)
            || fileName.Contains("uninstall", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsIgnoredShortcutName(string name)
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

    public static bool IsExcludedPath(string path, IReadOnlyList<string>? excludedPrefixes)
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

    public static string NormalizeAppToken(string? raw)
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

    private static bool HasIgnoredTargetFileName(string fileName)
    {
        for (int i = 0; i < s_ignoredTargetFileNamePrefixes.Length; i++)
        {
            if (fileName.StartsWith(s_ignoredTargetFileNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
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

    private static string NormalizeDirectoryPrefix(string dir)
    {
        string trimmed = dir.TrimEnd('\\', '/');
        return trimmed.Length == 0 ? dir : trimmed + "\\";
    }
}
