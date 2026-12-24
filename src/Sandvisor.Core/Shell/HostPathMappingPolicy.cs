using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Shell;

public enum HostPathPolicyDecision
{
    Allowed = 0,
    BlockedSystemOrDataPath = 1,
    BlockedReadWriteSensitivePath = 2,
    BlockedSingleFileReadWrite = 3,
    BlockedInvalidOrRemotePath = 4,
    RequiresDriveRootReadWriteConfirmation = 5,
}

public sealed record HostPathPolicyEvaluation(
    HostPathPolicyDecision Decision,
    string NormalizedPath,
    string? ErrorCode = null,
    string? Message = null)
{
    public bool IsBlocked => Decision is HostPathPolicyDecision.BlockedSystemOrDataPath
        or HostPathPolicyDecision.BlockedReadWriteSensitivePath
        or HostPathPolicyDecision.BlockedSingleFileReadWrite
        or HostPathPolicyDecision.BlockedInvalidOrRemotePath;

    public bool RequiresExplicitConfirmation =>
        Decision == HostPathPolicyDecision.RequiresDriveRootReadWriteConfirmation;
}

public static class HostPathMappingPolicy
{
    public static FileDeliveryMode ResolveEffectiveMode(FileDeliveryMode requestedMode, bool isFile)
    {
        return requestedMode switch
        {
            FileDeliveryMode.Auto => isFile ? FileDeliveryMode.Copy : FileDeliveryMode.MapReadOnly,
            FileDeliveryMode.Copy => FileDeliveryMode.Copy,
            FileDeliveryMode.MapReadOnly => FileDeliveryMode.MapReadOnly,
            FileDeliveryMode.MapReadWrite => FileDeliveryMode.MapReadWrite,
            _ => isFile ? FileDeliveryMode.Copy : FileDeliveryMode.MapReadOnly,
        };
    }

    public static HostPathPolicyEvaluation Evaluate(
        string rawPath,
        bool isFile,
        FileDeliveryMode deliveryMode,
        string? dataRootPath = null,
        string? updatesStagingRootPath = null,
        string? callerUserProfilePath = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedInvalidOrRemotePath,
                string.Empty,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedInvalid", string.Empty));
        }

        string trimmed = rawPath.Trim().Trim('"').Trim();
        if (!TryNormalizeLocalDrivePath(trimmed, out string normalizedPath))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedInvalidOrRemotePath,
                trimmed,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedInvalid", trimmed));
        }

        FileDeliveryMode effectiveMode = ResolveEffectiveMode(deliveryMode, isFile);

        // Route 1: single/multi-file Read-Write mapping is strictly disallowed.
        if (isFile && effectiveMode == FileDeliveryMode.MapReadWrite)
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedSingleFileReadWrite,
                normalizedPath,
                IpcErrorCodes.SingleFileReadWriteUnsupported,
                SandvisorLocalizer.Get("ServiceErr.SingleFileReadWriteUnsupported"));
        }

        string windowsDir = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string systemDriveRoot = GetVolumeRootSafe(windowsDir);
        string programDataRoot = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string programFilesRoot = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86Root = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432Root = NormalizeSafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string processUserProfile = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        string effectiveUserProfile = !string.IsNullOrWhiteSpace(callerUserProfilePath)
            ? NormalizeSafe(callerUserProfilePath)
            : processUserProfile;
        string usersRoot = GetParentDirectorySafe(effectiveUserProfile);
        if (string.IsNullOrEmpty(usersRoot))
        {
            usersRoot = GetParentDirectorySafe(processUserProfile);
        }

        string defaultUsersRoot = !string.IsNullOrEmpty(systemDriveRoot)
            ? NormalizeSafe(Path.Combine(systemDriveRoot, "Users"))
            : string.Empty;

        string configuredDataRoot = NormalizeSafe(
            string.IsNullOrWhiteSpace(dataRootPath) ? SandvisorConstants.DefaultDataRoot : dataRootPath);
        string defaultDataRoot = NormalizeSafe(SandvisorConstants.DefaultDataRoot);
        string updatesRoot = NormalizeSafe(
            string.IsNullOrWhiteSpace(updatesStagingRootPath)
                ? SandvisorConstants.DefaultUpdatesStagingRoot
                : updatesStagingRootPath);

        // Hard-blocked for BOTH mapping and copy:
        // 1. System drive root (e.g., C:\)
        // 2. %SystemRoot% and all descendants
        // 3. CommonApplicationData root (e.g., C:\ProgramData)
        // 4. Users root (both <SystemDrive>\Users and caller profile parent)
        // 5. Sandvisor data roots & updates staging root (exact, descendants, AND ancestors)
        if ((!string.IsNullOrEmpty(systemDriveRoot) && PathsEqual(normalizedPath, systemDriveRoot))
            || (!string.IsNullOrEmpty(windowsDir) && IsSameOrDescendant(normalizedPath, windowsDir))
            || (!string.IsNullOrEmpty(programDataRoot) && PathsEqual(normalizedPath, programDataRoot))
            || (!string.IsNullOrEmpty(usersRoot) && PathsEqual(normalizedPath, usersRoot))
            || (!string.IsNullOrEmpty(defaultUsersRoot) && PathsEqual(normalizedPath, defaultUsersRoot))
            || IsSameOrAncestorOrDescendant(normalizedPath, configuredDataRoot)
            || IsSameOrAncestorOrDescendant(normalizedPath, defaultDataRoot)
            || IsSameOrAncestorOrDescendant(normalizedPath, updatesRoot))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedSystemOrDataPath,
                normalizedPath,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", normalizedPath));
        }

        // Additional hard-blocks specifically for Read-Write mapping:
        if (effectiveMode == FileDeliveryMode.MapReadWrite)
        {
            if ((!string.IsNullOrEmpty(effectiveUserProfile) && PathsEqual(normalizedPath, effectiveUserProfile))
                || (!string.IsNullOrEmpty(processUserProfile) && PathsEqual(normalizedPath, processUserProfile))
                || (!string.IsNullOrEmpty(programFilesRoot) && IsSameOrDescendant(normalizedPath, programFilesRoot))
                || (!string.IsNullOrEmpty(programFilesX86Root) && IsSameOrDescendant(normalizedPath, programFilesX86Root))
                || (!string.IsNullOrEmpty(programW6432Root) && IsSameOrDescendant(normalizedPath, programW6432Root))
                || (!string.IsNullOrEmpty(programDataRoot) && IsSameOrDescendant(normalizedPath, programDataRoot)))
            {
                return new HostPathPolicyEvaluation(
                    HostPathPolicyDecision.BlockedReadWriteSensitivePath,
                    normalizedPath,
                    IpcErrorCodes.SensitivePathBlocked,
                    SandvisorLocalizer.Format("ServiceErr.PathBlockedReadWriteSensitive", normalizedPath));
            }

            if (!isFile && IsDriveRoot(normalizedPath))
            {
                return new HostPathPolicyEvaluation(
                    HostPathPolicyDecision.RequiresDriveRootReadWriteConfirmation,
                    normalizedPath,
                    ErrorCode: null,
                    Message: SandvisorLocalizer.Format("ServiceWarn.DriveRootReadWriteConfirm", normalizedPath));
            }
        }

        return new HostPathPolicyEvaluation(HostPathPolicyDecision.Allowed, normalizedPath);
    }

    public static HostPathPolicyEvaluation EvaluateHostWriteDestination(
        string rawPath,
        string? dataRootPath = null,
        string? updatesStagingRootPath = null,
        string? callerUserProfilePath = null)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedInvalidOrRemotePath,
                string.Empty,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedInvalid", string.Empty));
        }

        string trimmed = rawPath.Trim().Trim('"').Trim();
        if ((trimmed.Length > 2 && trimmed.AsSpan(2).Contains(':'))
            || !TryNormalizeLocalDrivePath(trimmed, out string normalizedPath))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedInvalidOrRemotePath,
                trimmed,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedInvalid", trimmed));
        }

        string windowsDir = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string systemDriveRoot = GetVolumeRootSafe(windowsDir);
        string programDataRoot = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string programFilesRoot = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86Root = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432Root = NormalizeSafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string processUserProfile = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        string effectiveUserProfile = !string.IsNullOrWhiteSpace(callerUserProfilePath)
            ? NormalizeSafe(callerUserProfilePath)
            : processUserProfile;
        string usersRoot = GetParentDirectorySafe(effectiveUserProfile);
        if (string.IsNullOrEmpty(usersRoot))
        {
            usersRoot = GetParentDirectorySafe(processUserProfile);
        }

        string defaultUsersRoot = !string.IsNullOrEmpty(systemDriveRoot)
            ? NormalizeSafe(Path.Combine(systemDriveRoot, "Users"))
            : string.Empty;

        string configuredDataRoot = NormalizeSafe(
            string.IsNullOrWhiteSpace(dataRootPath) ? SandvisorConstants.DefaultDataRoot : dataRootPath);
        string defaultDataRoot = NormalizeSafe(SandvisorConstants.DefaultDataRoot);
        string updatesRoot = NormalizeSafe(
            string.IsNullOrWhiteSpace(updatesStagingRootPath)
                ? SandvisorConstants.DefaultUpdatesStagingRoot
                : updatesStagingRootPath);

        if (IsDriveRoot(normalizedPath)
            || (!string.IsNullOrEmpty(systemDriveRoot) && PathsEqual(normalizedPath, systemDriveRoot))
            || (!string.IsNullOrEmpty(windowsDir) && IsSameOrDescendant(normalizedPath, windowsDir))
            || (!string.IsNullOrEmpty(programDataRoot) && IsSameOrDescendant(normalizedPath, programDataRoot))
            || (!string.IsNullOrEmpty(programFilesRoot) && IsSameOrDescendant(normalizedPath, programFilesRoot))
            || (!string.IsNullOrEmpty(programFilesX86Root) && IsSameOrDescendant(normalizedPath, programFilesX86Root))
            || (!string.IsNullOrEmpty(programW6432Root) && IsSameOrDescendant(normalizedPath, programW6432Root))
            || (!string.IsNullOrEmpty(usersRoot) && PathsEqual(normalizedPath, usersRoot))
            || (!string.IsNullOrEmpty(defaultUsersRoot) && PathsEqual(normalizedPath, defaultUsersRoot))
            || (!string.IsNullOrEmpty(effectiveUserProfile) && PathsEqual(normalizedPath, effectiveUserProfile))
            || (!string.IsNullOrEmpty(processUserProfile) && PathsEqual(normalizedPath, processUserProfile))
            || IsSameOrAncestorOrDescendant(normalizedPath, configuredDataRoot)
            || IsSameOrAncestorOrDescendant(normalizedPath, defaultDataRoot)
            || IsSameOrAncestorOrDescendant(normalizedPath, updatesRoot))
        {
            return new HostPathPolicyEvaluation(
                HostPathPolicyDecision.BlockedSystemOrDataPath,
                normalizedPath,
                IpcErrorCodes.SensitivePathBlocked,
                SandvisorLocalizer.Format("ServiceErr.PathBlockedHostWrite", normalizedPath));
        }

        return new HostPathPolicyEvaluation(HostPathPolicyDecision.Allowed, normalizedPath);
    }

    public static bool IsDriveRoot(string normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath))
        {
            return false;
        }

        string? root = Path.GetPathRoot(normalizedPath);
        if (string.IsNullOrEmpty(root))
        {
            return false;
        }

        return PathsEqual(normalizedPath, root);
    }

    public static bool IsSameOrDescendant(string candidatePath, string rootPath)
    {
        if (string.IsNullOrEmpty(candidatePath) || string.IsNullOrEmpty(rootPath))
        {
            return false;
        }

        string normCandidate = TrimNonRootSeparator(candidatePath);
        string normRoot = TrimNonRootSeparator(rootPath);

        if (string.Equals(normCandidate, normRoot, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (normRoot.EndsWith('\\'))
        {
            return normCandidate.StartsWith(normRoot, StringComparison.OrdinalIgnoreCase);
        }

        return normCandidate.Length > normRoot.Length
            && normCandidate.StartsWith(normRoot, StringComparison.OrdinalIgnoreCase)
            && normCandidate[normRoot.Length] == '\\';
    }

    private static bool IsSameOrAncestorOrDescendant(string candidatePath, string protectedPath)
    {
        if (string.IsNullOrEmpty(protectedPath))
        {
            return false;
        }

        return IsSameOrDescendant(candidatePath, protectedPath)
            || IsSameOrDescendant(protectedPath, candidatePath);
    }

    private static bool TryNormalizeLocalDrivePath(string rawPath, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return false;
        }

        try
        {
            string full = PipeSecurityHelper.ValidateCallerHostPathSyntax(rawPath);
            normalizedPath = TrimNonRootSeparator(full);
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    public static bool TryValidateDataRootPath(
        string? rawPath,
        out string normalizedPath,
        out string errorMessage,
        out bool isPolicyBlock,
        bool requireEmptyOrExistingState = true)
    {
        normalizedPath = string.Empty;
        errorMessage = string.Empty;
        isPolicyBlock = false;

        if (string.IsNullOrWhiteSpace(rawPath))
        {
            errorMessage = "Data root path must be a non-empty absolute local directory path.";
            return false;
        }

        string cleaned = rawPath.Trim().Trim('"').Trim();
        string validated;
        try
        {
            validated = PipeSecurityHelper.ValidateCallerHostPathSyntax(cleaned);
        }
        catch (ArgumentException ex)
        {
            errorMessage = $"Invalid data-root path '{rawPath}': {ex.Message}";
            return false;
        }

        string trimmed = Path.TrimEndingDirectorySeparator(validated);
        if (IsDriveRoot(validated))
        {
            isPolicyBlock = true;
            errorMessage = $"Data root path '{validated}' cannot be a drive root.";
            return false;
        }

        string windowsDir = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        string programFiles = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        string programFilesX86 = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        string programW6432 = NormalizeSafe(Environment.GetEnvironmentVariable("ProgramW6432"));
        string programData = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        string defaultDataRoot = NormalizeSafe(SandvisorConstants.DefaultDataRoot);
        string updatesRoot = NormalizeSafe(SandvisorConstants.DefaultUpdatesStagingRoot);
        string userProfile = NormalizeSafe(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        string usersRoot = GetParentDirectorySafe(userProfile);
        string systemDriveRoot = GetVolumeRootSafe(windowsDir);
        string defaultUsersRoot = !string.IsNullOrEmpty(systemDriveRoot)
            ? NormalizeSafe(Path.Combine(systemDriveRoot, "Users"))
            : string.Empty;
        string targetVolumeRoot = GetVolumeRootSafe(trimmed);
        string targetRecycleBin = !string.IsNullOrEmpty(targetVolumeRoot)
            ? NormalizeSafe(Path.Combine(targetVolumeRoot, "$Recycle.Bin"))
            : string.Empty;
        string targetSystemVolumeInfo = !string.IsNullOrEmpty(targetVolumeRoot)
            ? NormalizeSafe(Path.Combine(targetVolumeRoot, "System Volume Information"))
            : string.Empty;

        bool blockedProgramData = !string.IsNullOrEmpty(programData)
            && IsSameOrDescendant(trimmed, programData)
            && !PathsEqual(trimmed, defaultDataRoot);

        if ((!string.IsNullOrEmpty(windowsDir) && IsSameOrDescendant(trimmed, windowsDir))
            || (!string.IsNullOrEmpty(programFiles) && IsSameOrDescendant(trimmed, programFiles))
            || (!string.IsNullOrEmpty(programFilesX86) && IsSameOrDescendant(trimmed, programFilesX86))
            || (!string.IsNullOrEmpty(programW6432) && IsSameOrDescendant(trimmed, programW6432))
            || (!string.IsNullOrEmpty(usersRoot) && IsSameOrDescendant(trimmed, usersRoot))
            || (!string.IsNullOrEmpty(defaultUsersRoot) && IsSameOrDescendant(trimmed, defaultUsersRoot))
            || (!string.IsNullOrEmpty(updatesRoot) && IsSameOrDescendant(trimmed, updatesRoot))
            || (!string.IsNullOrEmpty(targetRecycleBin) && IsSameOrDescendant(trimmed, targetRecycleBin))
            || (!string.IsNullOrEmpty(targetSystemVolumeInfo) && IsSameOrDescendant(trimmed, targetSystemVolumeInfo))
            || blockedProgramData)
        {
            isPolicyBlock = true;
            errorMessage = $"Refusing unsafe data-root path '{trimmed}'. Changing data-root applies SYSTEM+Administrators-only ACL ownership to the directory.";
            return false;
        }

        // Check existing path ancestors and target itself for reparse points / symlinks.
        string? probe = trimmed;
        while (!string.IsNullOrEmpty(probe))
        {
            if (Directory.Exists(probe) || File.Exists(probe))
            {
                try
                {
                    if ((File.GetAttributes(probe) & FileAttributes.ReparsePoint) != 0)
                    {
                        isPolicyBlock = true;
                        errorMessage = $"Refusing data-root path '{trimmed}' because '{probe}' is a symbolic link or reparse point.";
                        return false;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    isPolicyBlock = true;
                    errorMessage = $"Unable to inspect data-root path '{probe}': {ex.Message}";
                    return false;
                }
            }

            string? parent = Path.GetDirectoryName(probe);
            if (string.IsNullOrEmpty(parent) || string.Equals(parent, probe, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            probe = parent;
        }

        if (File.Exists(trimmed))
        {
            isPolicyBlock = true;
            errorMessage = $"Data root path '{trimmed}' points to an existing file.";
            return false;
        }

        if (requireEmptyOrExistingState
            && !TryValidateDataRootDirectoryContents(trimmed, out string contentsError))
        {
            isPolicyBlock = true;
            errorMessage = contentsError;
            return false;
        }

        normalizedPath = trimmed;
        return true;
    }

    internal static bool TryValidateDataRootDirectoryContents(string normalizedPath, out string errorMessage)
    {
        errorMessage = string.Empty;
        if (!Directory.Exists(normalizedPath))
        {
            return true;
        }

        try
        {
            bool hasAnyEntry = Directory.EnumerateFileSystemEntries(normalizedPath).Any();
            if (hasAnyEntry)
            {
                string stateFile = Path.Combine(normalizedPath, "state.json");
                if (!File.Exists(stateFile)
                    || (File.GetAttributes(stateFile) & FileAttributes.ReparsePoint) != 0)
                {
                    errorMessage = $"Refusing non-empty directory '{normalizedPath}' as data-root because it is not an existing Sandvisor data directory.";
                    return false;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            errorMessage = $"Unable to inspect existing data-root directory '{normalizedPath}': {ex.Message}";
            return false;
        }

        return true;
    }

    private static string NormalizeSafe(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        try
        {
            return TrimNonRootSeparator(Path.GetFullPath(path.Trim()));
        }
        catch (ArgumentException)
        {
            return string.Empty;
        }
        catch (NotSupportedException)
        {
            return string.Empty;
        }
        catch (PathTooLongException)
        {
            return string.Empty;
        }
    }

    private static string GetVolumeRootSafe(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return string.Empty;
        }

        string? root = Path.GetPathRoot(path);
        return string.IsNullOrEmpty(root) ? string.Empty : NormalizeSafe(root);
    }

    private static string GetParentDirectorySafe(string path)
    {
        if (string.IsNullOrEmpty(path) || IsDriveRoot(path))
        {
            return string.Empty;
        }

        string? parent = Path.GetDirectoryName(TrimNonRootSeparator(path));
        return string.IsNullOrEmpty(parent) ? string.Empty : NormalizeSafe(parent);
    }

    private static bool PathsEqual(string a, string b)
    {
        return string.Equals(TrimNonRootSeparator(a), TrimNonRootSeparator(b), StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimNonRootSeparator(string path)
    {
        string trimmed = path.Replace('/', '\\');
        if (trimmed.Length == 3 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && trimmed[2] == '\\')
        {
            return trimmed;
        }

        trimmed = trimmed.TrimEnd('\\');
        if (trimmed.Length == 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':')
        {
            return trimmed + @"\";
        }

        return trimmed;
    }
}
