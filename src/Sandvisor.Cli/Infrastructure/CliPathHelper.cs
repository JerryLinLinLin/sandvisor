using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;

namespace Sandvisor.Cli.Infrastructure;

internal static class CliPathHelper
{
    public static string NormalizeLocalHostPath(
        string rawPath,
        string baseDirectory,
        string optionContext,
        string? command = null)
    {
        try
        {
            return SkillPathSecurity.NormalizeLocalHostPath(rawPath, baseDirectory, optionContext);
        }
        catch (SkillOperationException ex)
        {
            throw ToCliException(ex, command);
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

        string windowsDir = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string programFiles = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86 = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432 = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string programData = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string defaultDataRoot = SkillPathSecurity.NormalizeDirectorySafe(SandvisorConstants.DefaultDataRoot);
        string updatesRoot = SkillPathSecurity.NormalizeDirectorySafe(SandvisorConstants.DefaultUpdatesStagingRoot);
        string userProfile = SkillPathSecurity.NormalizeDirectorySafe(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        string usersRoot = !string.IsNullOrEmpty(userProfile)
            ? SkillPathSecurity.NormalizeDirectorySafe(Path.GetDirectoryName(userProfile))
            : string.Empty;
        string systemDriveRoot = !string.IsNullOrEmpty(windowsDir)
            ? SkillPathSecurity.NormalizeDirectorySafe(Path.GetPathRoot(windowsDir))
            : string.Empty;
        string defaultUsersRoot = !string.IsNullOrEmpty(systemDriveRoot)
            ? SkillPathSecurity.NormalizeDirectorySafe(Path.Combine(systemDriveRoot, "Users"))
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
        try
        {
            return SkillPathSecurity.ValidateSafeProjectDirectory(rawProjectDir, currentDirectory, userProfileDirectory);
        }
        catch (SkillOperationException ex)
        {
            throw ToCliException(ex, command);
        }
    }

    public static void EnsureNoReparsePointInPathChain(string fullPath, string? command = null)
    {
        try
        {
            SkillPathSecurity.EnsureNoReparsePointInPathChain(fullPath);
        }
        catch (SkillOperationException ex)
        {
            throw ToCliException(ex, command);
        }
    }

    public static CliException ToCliException(SkillOperationException ex, string? command) => ex.ErrorKind switch
    {
        SkillOperationErrorKind.NotFound => CliException.NotFound(ex.Message, ex.Hint, command),
        SkillOperationErrorKind.AccessDenied => CliException.AccessDenied(ex.ErrorCode, ex.Message, ex.Hint, command),
        SkillOperationErrorKind.PreconditionFailed => CliException.PreconditionFailed(ex.ErrorCode, ex.Message, ex.Hint, command),
        _ => CliException.Usage(ex.Message, ex.Hint, command),
    };
}
