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

        if (!HostPathMappingPolicy.TryValidateDataRootPath(
                rawPath,
                out string validated,
                out string errorMessage,
                out bool isPolicyBlock,
                requireEmptyOrExistingState: true))
        {
            if (isPolicyBlock)
            {
                throw CliException.PreconditionFailed(
                    IpcErrorCodes.SensitivePathBlocked,
                    errorMessage,
                    hint: "Use C:\\ProgramData\\Sandvisor or a dedicated empty non-system directory such as D:\\SandvisorData.",
                    command: command);
            }

            throw CliException.Usage(
                $"{errorMessage} Provide a full local directory path (e.g., D:\\SandvisorData).",
                command: command);
        }

        return validated;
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
