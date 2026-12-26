using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Core.Skills;

public static class SkillPathSecurity
{
    public static string NormalizeLocalHostPath(
        string rawPath,
        string baseDirectory,
        string optionContext)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Path for {optionContext} cannot be empty.");
        }

        string cleaned = rawPath.Trim().Trim('"').Trim();
        if (string.IsNullOrWhiteSpace(cleaned)
            || cleaned.Contains('\0', StringComparison.Ordinal)
            || cleaned.StartsWith(@"\\", StringComparison.Ordinal)
            || cleaned.StartsWith("//", StringComparison.Ordinal)
            || cleaned.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Invalid host path '{rawPath}' for {optionContext}. Only local drive paths are supported (UNC and device paths are not permitted).");
        }

        // Reject root-relative (\foo), drive-relative (C:foo), and NTFS Alternate Data Streams (file.txt:stream).
        if (cleaned.StartsWith('\\') || cleaned.StartsWith('/'))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Invalid host path '{rawPath}' for {optionContext}. Root-relative paths are not permitted; specify a full drive path (e.g., C:\\Folder\\File) or a relative path.");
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
                throw new SkillOperationException(
                    SkillOperationErrorKind.Usage,
                    IpcErrorCodes.InvalidArgument,
                    $"Invalid host path '{rawPath}' for {optionContext}. Drive-relative paths and NTFS alternate data streams are not permitted.");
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
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Invalid host path '{rawPath}' for {optionContext}: {ex.Message}");
        }

        try
        {
            return SafeHostFileAccess.ValidateCallerHostPathSyntax(fullPath);
        }
        catch (ArgumentException ex)
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Invalid host path '{rawPath}' for {optionContext}: {ex.Message}");
        }
    }

    public static string ValidateSafeProjectDirectory(
        string rawProjectDir,
        string currentDirectory,
        string userProfileDirectory)
    {
        string normalized = NormalizeLocalHostPath(rawProjectDir, currentDirectory, "--project-dir");
        string trimmed = Path.TrimEndingDirectorySeparator(normalized);

        if (HostPathMappingPolicy.IsDriveRoot(normalized))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Project directory '{normalized}' cannot be a drive root.",
                hint: "Pass --project-dir <repo-path> pointing to a project directory, or use --scope global.");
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
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Refusing system directory '{trimmed}' for project-scoped skill installation.",
                hint: "Pass --project-dir <repo-path> targeting your workspace, or use --scope global.");
        }

        if (!string.IsNullOrEmpty(normalizedProfile)
            && string.Equals(trimmed, normalizedProfile, StringComparison.OrdinalIgnoreCase))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.Usage,
                IpcErrorCodes.InvalidArgument,
                $"Project directory '{trimmed}' is your user profile directory, which collides with global skill paths.",
                hint: "Use --scope global to install globally, or pass --project-dir <repo-path> for a specific project.");
        }

        EnsureNoReparsePointInPathChain(trimmed);
        return trimmed;
    }

    public static void EnsureNoReparsePointInPathChain(string fullPath)
    {
        string normalized = Path.GetFullPath(fullPath);
        string? root = Path.GetPathRoot(normalized);
        if (string.IsNullOrEmpty(root))
        {
            return;
        }

        string normalizedRoot = root.EndsWith('\\') ? root : root + @"\";
        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            normalizedRoot,
            out bool rootExists,
            out _,
            out bool rootIsReparsePoint,
            out string? rootCanonicalPath,
            out int rootWin32Error))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.AccessDenied,
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect drive root '{normalizedRoot}' safely (Win32 error {rootWin32Error}).");
        }

        if (rootExists)
        {
            if (rootIsReparsePoint)
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.PreconditionFailed,
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing to traverse reparse point at drive root '{normalizedRoot}'.");
            }

            if (!string.IsNullOrWhiteSpace(rootCanonicalPath)
                && !string.Equals(
                    rootCanonicalPath.TrimEnd('\\'),
                    normalizedRoot.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.PreconditionFailed,
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing path '{normalized}' because drive root '{normalizedRoot}' resolves to '{rootCanonicalPath}'.");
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
            if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
                current,
                out bool exists,
                out _,
                out bool isReparsePoint,
                out string? canonicalFinalPath,
                out int win32Error))
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.AccessDenied,
                    IpcErrorCodes.AccessDenied,
                    $"Unable to inspect path '{current}' safely (Win32 error {win32Error}).");
            }

            if (!exists)
            {
                break;
            }

            if (isReparsePoint)
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.PreconditionFailed,
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing to traverse reparse point (junction or symlink) at '{current}'.");
            }

            if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
                && !string.Equals(
                    Path.TrimEndingDirectorySeparator(canonicalFinalPath),
                    Path.TrimEndingDirectorySeparator(current),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.PreconditionFailed,
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Refusing path '{current}' because its resolved target '{canonicalFinalPath}' differs from the expected path.");
            }
        }
    }

    public static string EnsureDirectorySegmentBySegmentNoReparse(
        string verifiedBaseRoot,
        string targetDirectory)
    {
        string baseFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(verifiedBaseRoot));
        string targetFull = Path.TrimEndingDirectorySeparator(Path.GetFullPath(targetDirectory));

        if (!HostPathMappingPolicy.IsSameOrDescendant(targetFull, baseFull))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"Target directory '{targetFull}' escapes verified base root '{baseFull}'.");
        }

        EnsureNoReparsePointInPathChain(baseFull);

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
                throw new SkillOperationException(
                    SkillOperationErrorKind.PreconditionFailed,
                    IpcErrorCodes.SensitivePathBlocked,
                    $"Invalid path segment '{segment}' in '{targetFull}'.");
            }

            current = Path.Combine(current, segment);
            if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
                current,
                out bool exists,
                out bool isDirectory,
                out bool isReparsePoint,
                out string? canonicalFinalPath,
                out int win32Error))
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.AccessDenied,
                    IpcErrorCodes.AccessDenied,
                    $"Unable to inspect directory '{current}' safely (Win32 error {win32Error}).");
            }

            if (exists)
            {
                if (isReparsePoint)
                {
                    throw new SkillOperationException(
                        SkillOperationErrorKind.PreconditionFailed,
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Refusing to traverse reparse point (junction or symlink) at '{current}'.");
                }

                if (!isDirectory)
                {
                    throw new SkillOperationException(
                        SkillOperationErrorKind.PreconditionFailed,
                        IpcErrorCodes.Conflict,
                        $"Expected directory at '{current}', but a file already exists there.");
                }

                if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
                    && !string.Equals(
                        Path.TrimEndingDirectorySeparator(canonicalFinalPath),
                        Path.TrimEndingDirectorySeparator(current),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new SkillOperationException(
                        SkillOperationErrorKind.PreconditionFailed,
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Directory '{current}' resolved unexpectedly to '{canonicalFinalPath}'.");
                }
            }
            else
            {
                Directory.CreateDirectory(current);

                if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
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
                    throw new SkillOperationException(
                        SkillOperationErrorKind.PreconditionFailed,
                        IpcErrorCodes.SensitivePathBlocked,
                        $"Directory verification failed immediately after creating '{current}' (Win32 error {createdErr}).");
                }
            }
        }

        return targetFull;
    }

    public static void VerifyLeafFileNotReparseUnderRoot(
        string skillRoot,
        string leafFilePath,
        bool mustExist)
    {
        string normalizedRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(skillRoot));
        string normalizedLeaf = Path.GetFullPath(leafFilePath);

        if (!HostPathMappingPolicy.IsSameOrDescendant(normalizedLeaf, normalizedRoot)
            || string.Equals(normalizedLeaf, normalizedRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"File path '{normalizedLeaf}' escapes skill directory '{normalizedRoot}'.");
        }

        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
            normalizedLeaf,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out string? canonicalFinalPath,
            out int win32Error))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.AccessDenied,
                IpcErrorCodes.AccessDenied,
                $"Unable to inspect file '{normalizedLeaf}' safely (Win32 error {win32Error}).");
        }

        if (!exists)
        {
            if (mustExist)
            {
                throw new SkillOperationException(
                    SkillOperationErrorKind.NotFound,
                    IpcErrorCodes.NotFound,
                    $"File '{normalizedLeaf}' was not found.");
            }

            return;
        }

        if (isReparsePoint)
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"Refusing to operate on symlink/reparse point file '{normalizedLeaf}'.");
        }

        if (isDirectory)
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.Conflict,
                $"Expected a file at '{normalizedLeaf}', but found a directory.");
        }

        if (!string.IsNullOrWhiteSpace(canonicalFinalPath)
            && !string.Equals(canonicalFinalPath, normalizedLeaf, StringComparison.OrdinalIgnoreCase))
        {
            throw new SkillOperationException(
                SkillOperationErrorKind.PreconditionFailed,
                IpcErrorCodes.SensitivePathBlocked,
                $"File '{normalizedLeaf}' resolved unexpectedly to '{canonicalFinalPath}'.");
        }
    }

    public static string NormalizeDirectorySafe(string? path)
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
