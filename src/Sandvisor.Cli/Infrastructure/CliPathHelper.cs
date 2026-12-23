using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Infrastructure;

internal static class CliPathHelper
{
    public static string NormalizeLocalHostPath(
        string rawPath,
        string baseDirectory,
        string optionContext,
        string? command = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw CliException.Usage($"Path for {optionContext} cannot be empty.", command: command);
        }

        string cleaned = rawPath.Trim().Trim('"').Trim();
        if (string.IsNullOrWhiteSpace(cleaned)
            || cleaned.Contains('\0', StringComparison.Ordinal)
            || cleaned.StartsWith(@"\\", StringComparison.Ordinal)
            || cleaned.StartsWith("//", StringComparison.Ordinal)
            || cleaned.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw CliException.Usage(
                $"Invalid host path '{rawPath}' for {optionContext}. Only local drive paths are supported (UNC and device paths are not permitted).",
                command: command);
        }

        // Reject root-relative (\foo), drive-relative (C:foo), and NTFS Alternate Data Streams (file.txt:stream).
        if (cleaned.StartsWith('\\') || cleaned.StartsWith('/'))
        {
            throw CliException.Usage(
                $"Invalid host path '{rawPath}' for {optionContext}. Root-relative paths are not permitted; specify a full drive path (e.g., C:\\Folder\\File) or a relative path.",
                command: command);
        }

        int firstColon = cleaned.IndexOf(':', StringComparison.Ordinal);
        if (firstColon >= 0)
        {
            bool validDrivePrefix = firstColon == 1
                && char.IsAsciiLetter(cleaned[0])
                && cleaned.Length >= 3
                && (cleaned[2] == '\\' || cleaned[2] == '/');
            bool hasExtraColon = cleaned.IndexOf(':', firstColon + 1) >= 0;
            if (!validDrivePrefix || hasExtraColon)
            {
                throw CliException.Usage(
                    $"Invalid host path '{rawPath}' for {optionContext}. Drive-relative paths and NTFS alternate data streams are not permitted.",
                    command: command);
            }
        }

        string fullPath;
        try
        {
            fullPath = Path.IsPathFullyQualified(cleaned)
                ? Path.GetFullPath(cleaned)
                : Path.GetFullPath(cleaned, baseDirectory);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            throw CliException.Usage(
                $"Invalid host path '{rawPath}' for {optionContext}: {ex.Message}",
                command: command);
        }

        try
        {
            return PipeSecurityHelper.ValidateCallerHostPathSyntax(fullPath);
        }
        catch (ArgumentException ex)
        {
            throw CliException.Usage(
                $"Invalid host path '{rawPath}' for {optionContext}: {ex.Message}",
                command: command);
        }
    }

    public static string ValidateAbsoluteDataRootPath(string rawPath, string? command = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw CliException.Usage("Option 'data-root' requires a non-empty absolute directory path.", command: command);
        }

        string cleaned = rawPath.Trim().Trim('"').Trim();
        string validated;
        try
        {
            // Validate BEFORE normalizing so relative paths are rejected outright.
            validated = PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned);
        }
        catch (ArgumentException ex)
        {
            throw CliException.Usage(
                $"Invalid data-root path '{rawPath}': {ex.Message} Provide a full local directory path (e.g., D:\\SandvisorData).",
                command: command);
        }

        string trimmed = Path.TrimEndingDirectorySeparator(validated);
        if (HostPathMappingPolicy.IsDriveRoot(validated))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Data root path '{validated}' cannot be a drive root.",
                hint: "Choose a dedicated empty subdirectory such as D:\\SandvisorData.",
                command: command);
        }

        string windowsDir = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string programFiles = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86 = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432 = NormalizeDirectorySafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string programData = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string defaultDataRoot = NormalizeDirectorySafe(SandvisorConstants.DefaultDataRoot);
        string updatesRoot = NormalizeDirectorySafe(SandvisorConstants.DefaultUpdatesStagingRoot);
        string userProfile = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        string? usersRoot = !string.IsNullOrEmpty(userProfile)
            ? NormalizeDirectorySafe(Path.GetDirectoryName(userProfile))
            : string.Empty;
        string? systemDriveRoot = !string.IsNullOrEmpty(windowsDir)
            ? NormalizeDirectorySafe(Path.GetPathRoot(windowsDir))
            : string.Empty;
        string defaultUsersRoot = !string.IsNullOrEmpty(systemDriveRoot)
            ? NormalizeDirectorySafe(Path.Combine(systemDriveRoot, "Users"))
            : string.Empty;

        bool blockedProgramData = !string.IsNullOrEmpty(programData)
            && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programData)
            && !string.Equals(trimmed, defaultDataRoot, StringComparison.OrdinalIgnoreCase);

        if ((!string.IsNullOrEmpty(windowsDir) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, windowsDir))
            || (!string.IsNullOrEmpty(programFiles) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programFiles))
            || (!string.IsNullOrEmpty(programFilesX86) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programFilesX86))
            || (!string.IsNullOrEmpty(programW6432) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programW6432))
            || (!string.IsNullOrEmpty(usersRoot) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, usersRoot))
            || (!string.IsNullOrEmpty(defaultUsersRoot) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, defaultUsersRoot))
            || (!string.IsNullOrEmpty(updatesRoot) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, updatesRoot))
            || blockedProgramData)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing unsafe data-root path '{trimmed}'. Changing data-root applies SYSTEM+Administrators-only ACL ownership to the directory.",
                hint: "Use C:\\ProgramData\\Sandvisor or a dedicated non-system directory such as D:\\SandvisorData.",
                command: command);
        }

        EnsureNoReparsePointInPathChain(trimmed, command);
        return trimmed;
    }

    public static string ValidateSafeProjectDirectory(
        string rawProjectDir,
        string currentDirectory,
        string userProfileDirectory,
        string? command = null)
    {
        string normalized = NormalizeLocalHostPath(rawProjectDir, currentDirectory, "--project-dir", command);
        string trimmed = Path.TrimEndingDirectorySeparator(normalized);

        if (HostPathMappingPolicy.IsDriveRoot(normalized))
        {
            throw CliException.Usage(
                $"Project directory '{normalized}' cannot be a drive root.",
                hint: "Pass --project-dir <repo-path> pointing to a project directory, or use --scope global.",
                command: command);
        }

        string windowsDir = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string programFiles = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86 = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432 = NormalizeDirectorySafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string programData = NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string normalizedProfile = NormalizeDirectorySafe(userProfileDirectory);

        if ((!string.IsNullOrEmpty(windowsDir) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, windowsDir))
            || (!string.IsNullOrEmpty(programFiles) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programFiles))
            || (!string.IsNullOrEmpty(programFilesX86) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programFilesX86))
            || (!string.IsNullOrEmpty(programW6432) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programW6432))
            || (!string.IsNullOrEmpty(programData) && HostPathMappingPolicy.IsSameOrDescendant(trimmed, programData)))
        {
            throw CliException.Usage(
                $"Refusing system directory '{trimmed}' for project-scoped skill installation.",
                hint: "Pass --project-dir <repo-path> targeting your workspace, or use --scope global.",
                command: command);
        }

        if (!string.IsNullOrEmpty(normalizedProfile)
            && string.Equals(trimmed, normalizedProfile, StringComparison.OrdinalIgnoreCase))
        {
            throw CliException.Usage(
                $"Project directory '{trimmed}' is your user profile directory, which collides with global skill paths.",
                hint: "Use --scope global to install globally, or pass --project-dir <repo-path> for a specific project.",
                command: command);
        }

        EnsureNoReparsePointInPathChain(trimmed, command);
        return trimmed;
    }

    public static void EnsureNoReparsePointInPathChain(string fullPath, string? command = null)
    {
        string normalized = Path.GetFullPath(fullPath);
        string? root = Path.GetPathRoot(normalized);
        if (string.IsNullOrEmpty(root))
        {
            return;
        }

        string normalizedRoot = root.EndsWith('\\') ? root : root + @"\";
        if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
            normalizedRoot,
            out bool rootExists,
            out _,
            out bool rootIsReparsePoint,
            out string? rootCanonicalPath,
            out int rootWin32Error))
        {
            throw CliException.AccessDenied(
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect drive root '{normalizedRoot}' safely (Win32 error {rootWin32Error}).",
                command: command);
        }

        if (rootExists)
        {
            if (rootIsReparsePoint)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing to traverse reparse point at drive root '{normalizedRoot}'.",
                    command: command);
            }

            if (!string.IsNullOrWhiteSpace(rootCanonicalPath)
                && !string.Equals(
                    rootCanonicalPath.TrimEnd('\\'),
                    normalizedRoot.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing path '{normalized}' because drive root '{normalizedRoot}' resolves to '{rootCanonicalPath}'.",
                    command: command);
            }
        }

        string remainder = normalized[root.Length..];
        string[] segments = remainder.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);

        string current = root;
        for (int i = 0; i < segments.Length; i++)
        {
            current = Path.Combine(current, segments[i]);
            if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
                current,
                out bool exists,
                out _,
                out bool isReparsePoint,
                out string? canonicalFinalPath,
                out int win32Error))
            {
                throw CliException.AccessDenied(
                    IpcErrorCodes.AccessDenied,
                    $"Unable to inspect path '{current}' safely (Win32 error {win32Error}).",
                    command: command);
            }

            if (!exists)
            {
                break;
            }

            if (isReparsePoint)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing to traverse reparse point (junction or symlink) at '{current}'.",
                    command: command);
            }

            if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
                && !string.Equals(
                    Path.TrimEndingDirectorySeparator(canonicalFinalPath),
                    Path.TrimEndingDirectorySeparator(current),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing path '{current}' because its resolved target '{canonicalFinalPath}' differs from the expected path.",
                    command: command);
            }
        }
    }

    public static string EnsureDirectorySegmentBySegmentNoReparse(
        string verifiedBaseRoot,
        string targetDirectory,
        string? command = null)
    {
        string baseFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(verifiedBaseRoot));
        string targetFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDirectory));

        if (!HostPathMappingPolicy.IsSameOrDescendant(targetFull, baseFull))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Target directory '{targetFull}' escapes verified base root '{baseFull}'.",
                command: command);
        }

        EnsureNoReparsePointInPathChain(baseFull, command);

        string relative = Path.GetRelativePath(baseFull, targetFull);
        if (string.Equals(relative, ".", StringComparison.Ordinal))
        {
            return baseFull;
        }

        string[] segments = relative.Split(
            [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar],
            StringSplitOptions.RemoveEmptyEntries);

        string current = baseFull;
        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            if (segment is "." or ".." || segment.Contains(':', StringComparison.Ordinal))
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Invalid path segment '{segment}' in '{targetFull}'.",
                    command: command);
            }

            current = Path.Combine(current, segment);
            if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
                current,
                out bool exists,
                out bool isDirectory,
                out bool isReparsePoint,
                out string? canonicalFinalPath,
                out int win32Error))
            {
                throw CliException.AccessDenied(
                    IpcErrorCodes.AccessDenied,
                    $"Unable to inspect directory '{current}' safely (Win32 error {win32Error}).",
                    command: command);
            }

            if (exists)
            {
                if (isReparsePoint)
                {
                    throw CliException.PreconditionFailed(
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Refusing to traverse reparse point (junction or symlink) at '{current}'.",
                        command: command);
                }

                if (!isDirectory)
                {
                    throw CliException.PreconditionFailed(
                        IpcErrorCodes.Conflict,
                        $"Expected directory at '{current}', but a file already exists there.",
                        command: command);
                }

                if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
                    && !string.Equals(
                        Path.TrimEndingDirectorySeparator(canonicalFinalPath),
                        Path.TrimEndingDirectorySeparator(current),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw CliException.PreconditionFailed(
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Directory '{current}' resolved unexpectedly to '{canonicalFinalPath}'.",
                        command: command);
                }
            }
            else
            {
                Directory.CreateDirectory(current);

                if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
                    current,
                    out bool createdExists,
                    out bool createdIsDir,
                    out bool createdIsReparse,
                    out string? createdFinalPath,
                    out int createdErr)
                    || !createdExists
                    || !createdIsDir
                    || createdIsReparse
                    || (!string.IsNullOrWhiteSpace(createdFinalPath)
                        && !string.Equals(
                            Path.TrimEndingDirectorySeparator(createdFinalPath),
                            Path.TrimEndingDirectorySeparator(current),
                            StringComparison.OrdinalIgnoreCase)))
                {
                    throw CliException.PreconditionFailed(
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Directory verification failed immediately after creating '{current}' (Win32 error {createdErr}).",
                        command: command);
                }
            }
        }

        return targetFull;
    }

    public static void VerifyLeafFileNotReparseUnderRoot(
        string skillRoot,
        string leafFilePath,
        bool mustExist,
        string? command = null)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(skillRoot));
        string normalizedLeaf = Path.GetFullPath(leafFilePath);

        if (!HostPathMappingPolicy.IsSameOrDescendant(normalizedLeaf, normalizedRoot)
            || string.Equals(normalizedLeaf, normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"File path '{normalizedLeaf}' escapes skill directory '{normalizedRoot}'.",
                command: command);
        }

        if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
            normalizedLeaf,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out string? canonicalFinalPath,
            out int win32Error))
        {
            throw CliException.AccessDenied(
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect file '{normalizedLeaf}' safely (Win32 error {win32Error}).",
                command: command);
        }

        if (!exists)
        {
            if (mustExist)
            {
                throw CliException.NotFound($"File '{normalizedLeaf}' was not found.", command: command);
            }

            return;
        }

        if (isReparsePoint)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing to operate on symlink/reparse point file '{normalizedLeaf}'.",
                command: command);
        }

        if (isDirectory)
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.Conflict,
                $"Expected a file at '{normalizedLeaf}', but found a directory.",
                command: command);
        }

        if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
            && !string.Equals(canonicalFinalPath, normalizedLeaf, StringComparison.OrdinalIgnoreCase))
        {
            throw CliException.PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                $"File '{normalizedLeaf}' resolved unexpectedly to '{canonicalFinalPath}'.",
                command: command);
        }
    }

    private static string NormalizeDirectorySafe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path.Trim()));
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return string.Empty;
        }
    }
}
