using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Shell;

public sealed record PathAnalysisResult(
    string NormalizedPath,
    DropTargetKind Kind,
    bool RequiresHostInstallWarning,
    string? WarningMessage,
    string SuggestedActionLabel);

public static class PathSafetyAnalyzer
{
    private static readonly HashSet<string> s_packageInstallerExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".msi",
        ".msix",
        ".msixbundle",
        ".appx",
        ".appxbundle",
    };

    private static readonly HashSet<string> s_executableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".com",
    };

    private static readonly string[] s_installerNamePatterns =
    [
        "setup",
        "installer",
        "install",
        "update",
    ];

    private static readonly char[] s_directorySeparators =
    [
        Path.DirectorySeparatorChar,
        Path.AltDirectorySeparatorChar,
    ];

    public static PathAnalysisResult Analyze(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);

        string trimmedInput = path.Trim().Trim('"').Trim();
        ArgumentException.ThrowIfNullOrWhiteSpace(trimmedInput, nameof(path));

        bool hasTrailingSeparator = trimmedInput.EndsWith(Path.DirectorySeparatorChar)
            || trimmedInput.EndsWith(Path.AltDirectorySeparatorChar);

        // Validate strict local drive-letter syntax BEFORE any filesystem call so untrusted
        // clipboard/drop UNC or device paths (e.g. \\attacker\share\x) never trigger host DNS/SMB/NTLM probes.
        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(trimmedInput);
        string normalizedPath = Path.TrimEndingDirectorySeparator(fullPath);

        if (IsDirectoryTarget(normalizedPath, fullPath, hasTrailingSeparator))
        {
            return new PathAnalysisResult(
                normalizedPath,
                DropTargetKind.Folder,
                RequiresHostInstallWarning: false,
                WarningMessage: null,
                SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.Folder"));
        }

        string extension = Path.GetExtension(normalizedPath);

        if (s_packageInstallerExtensions.Contains(extension))
        {
            return new PathAnalysisResult(
                normalizedPath,
                DropTargetKind.Installer,
                RequiresHostInstallWarning: false,
                WarningMessage: null,
                SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.Installer"));
        }

        if (s_executableExtensions.Contains(extension))
        {
            if (IsInHostInstalledDirectory(normalizedPath))
            {
                string directory = Path.GetDirectoryName(normalizedPath) ?? normalizedPath;
                return new PathAnalysisResult(
                    normalizedPath,
                    DropTargetKind.HostInstalledExecutable,
                    RequiresHostInstallWarning: true,
                    WarningMessage: SandvisorLocalizer.Format("PathWarning.HostInstalled", directory),
                    SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.HostInstalled"));
            }

            if (string.Equals(extension, ".exe", StringComparison.OrdinalIgnoreCase) &&
                MatchesInstallerFileName(normalizedPath))
            {
                return new PathAnalysisResult(
                    normalizedPath,
                    DropTargetKind.Installer,
                    RequiresHostInstallWarning: false,
                    WarningMessage: null,
                    SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.Installer"));
            }

            return new PathAnalysisResult(
                normalizedPath,
                DropTargetKind.PortableExecutable,
                RequiresHostInstallWarning: false,
                WarningMessage: null,
                SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.PortableExecutable"));
        }

        return new PathAnalysisResult(
            normalizedPath,
            DropTargetKind.DocumentOrScript,
            RequiresHostInstallWarning: false,
            WarningMessage: null,
            SuggestedActionLabel: SandvisorLocalizer.Get("PathAction.DocumentOrScript"));
    }

    private static bool IsDirectoryTarget(string normalizedPath, string fullPath, bool hasTrailingSeparator)
    {
        if (Directory.Exists(normalizedPath))
        {
            return true;
        }

        if (File.Exists(normalizedPath))
        {
            return false;
        }

        if (hasTrailingSeparator)
        {
            return true;
        }

        string? root = Path.GetPathRoot(fullPath);
        return !string.IsNullOrEmpty(root)
            && string.Equals(
                Path.TrimEndingDirectorySeparator(root),
                normalizedPath,
                StringComparison.OrdinalIgnoreCase);
    }

    private static bool MatchesInstallerFileName(string filePath)
    {
        string fileNameWithoutExtension = Path.GetFileNameWithoutExtension(filePath);
        if (string.IsNullOrEmpty(fileNameWithoutExtension))
        {
            return false;
        }

        foreach (string pattern in s_installerNamePatterns)
        {
            if (fileNameWithoutExtension.Contains(pattern, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsInHostInstalledDirectory(string filePath)
    {
        string? directoryPath = Path.GetDirectoryName(filePath);
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        foreach (string protectedRoot in GetHostInstalledEnvironmentRoots())
        {
            if (IsPathWithinRoot(filePath, protectedRoot))
            {
                return true;
            }
        }

        return MatchesWellKnownHostInstallSegments(directoryPath);
    }

    private static List<string> GetHostInstalledEnvironmentRoots()
    {
        var roots = new List<string>(6);

        AddIfNotEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        AddIfNotEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        AddIfNotEmpty(roots, Environment.GetEnvironmentVariable("ProgramW6432"));
        AddIfNotEmpty(roots, Environment.GetFolderPath(Environment.SpecialFolder.Windows));

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            roots.Add(Path.Combine(localAppData, "Programs"));
            roots.Add(Path.Combine(localAppData, "Microsoft", "WindowsApps"));
        }

        return roots;
    }

    private static void AddIfNotEmpty(List<string> roots, string? candidate)
    {
        if (!string.IsNullOrWhiteSpace(candidate))
        {
            roots.Add(candidate);
        }
    }

    private static bool IsPathWithinRoot(string filePath, string rootDirectory)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDirectory));
        if (!filePath.StartsWith(normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (filePath.Length == normalizedRoot.Length)
        {
            return true;
        }

        char nextChar = filePath[normalizedRoot.Length];
        return nextChar == Path.DirectorySeparatorChar || nextChar == Path.AltDirectorySeparatorChar;
    }

    private static bool MatchesWellKnownHostInstallSegments(string directoryPath)
    {
        string? root = Path.GetPathRoot(directoryPath);
        string relativeDirectory = string.IsNullOrEmpty(root)
            ? directoryPath
            : directoryPath[root.Length..];

        string[] segments = relativeDirectory.Split(s_directorySeparators, StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return false;
        }

        if (string.Equals(segments[0], "Program Files", StringComparison.OrdinalIgnoreCase)
            || string.Equals(segments[0], "Program Files (x86)", StringComparison.OrdinalIgnoreCase)
            || string.Equals(segments[0], "Windows", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int index = 0; index < segments.Length; index++)
        {
            if (string.Equals(segments[index], "WindowsApps", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            if (index + 2 < segments.Length
                && string.Equals(segments[index], "AppData", StringComparison.OrdinalIgnoreCase)
                && string.Equals(segments[index + 1], "Local", StringComparison.OrdinalIgnoreCase)
                && string.Equals(segments[index + 2], "Programs", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
